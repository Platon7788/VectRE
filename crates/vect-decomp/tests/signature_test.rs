//! `signature` (B1, задача 4): параметры, возврат, соглашение, `preserved` и
//! `noreturn` на настоящем SSA из ассемблера — Win64 и x86.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_decomp::abi::{Abi, Convention, RBX, RCX, RDX, RSI, xmm};
use vect_decomp::frame::analyze_frame;
use vect_decomp::{
    Budget, Confidence, DiagnosticKind, Frame, Param, ParamLoc, Rel, Return, Signature, Slot,
    SlotKind, ValueKind, caller_site, infer_signature,
};
use vect_ir::OpCode;

/// Адреса всех `Call`/`CallInd` функции в порядке блоков и операций.
fn call_addrs(ssa: &vect_ir::SsaFunc) -> Vec<u64> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        .map(|o| o.addr)
        .collect()
}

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
    // Ширина 4, а не 8: `lea eax, [rcx+rdx]` считает адрес в ширине
    // указателя, но пишет в `eax` уже усечённым до четырёх байт и
    // зеро-расширенным в `rax` (задача 4b) — ядро видит настоящую
    // четырёхбайтовую запись слота и отвечает шириной операнда, а не
    // указателя. То же самое даёт `a_tail_call_returns_what_reaches_the_jump`
    // на `mov eax, ecx`.
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Hypothesis })
    );
    assert!(!s.noreturn);
    assert_eq!(s.purge, 0);
}

/// Win64: используется только r8 — rcx и rdx заполнены гипотезами, count 3,
/// confirmed_count (наименьшая арность) 3, confirmed_params 1 — две дыры
/// (MCP-02).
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
    assert_eq!(s.confirmed_params(), 1, "two hypothesis holes below the confirmed r8");
    assert_eq!(s.params[0].confidence, Confidence::Hypothesis);
    assert_eq!(s.params[2].confidence, Confidence::Confirmed);
    assert_eq!(s.confidence, Confidence::Hypothesis);
    // `mov rax, r8` — запись слота целиком: ширина возврата неизвестна, то
    // есть `ptr`.
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Hypothesis })
    );
}

/// Win64: xmm1 используется — параметр 1 вещественный; возврат через xmm0 — Float.
#[test]
fn xmm_registers_are_float_params_and_a_float_return() {
    let ssa = build(64, |a| {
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

#[test]
fn clearing_a_vector_register_does_not_invent_a_float_input_parameter() {
    let ssa = build(64, |a| {
        a.xorps(xmm1, xmm1)?;
        a.movaps(xmm0, xmm1)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert!(s.params.is_empty(), "{:?}", s.params);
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
        out_params: Vec::new(),
        ret_byte_fit: false,
        ret_pending: false,
        ret_width_guessed: false,
        ret_proof: Vec::new(),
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
    // Функция, видимая целиком и не читающая ничего, параметров не имеет,
    // что бы ни клал вызывающий (`signature_callers_test`); возврат — по
    // чтению вызывающего: `add eax, 1` reads the low dword, which confirms
    // no eight bytes (a `Hypothesis` register); `mov [rbx], rax` all of
    // `rax`.
    assert!(!site.ret_full);
    let empty = build(64, |a| a.ret());
    let efr = analyze_frame(&empty, &abi, budget()).value;
    let s = infer_signature(&empty, &efr, &abi, &[], &[site], budget()).value;
    assert_eq!(s.count(), 0);
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Hypothesis })
    );
    let whole = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.call(g)?;
        a.mov(qword_ptr(rbx), rax)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let wfr = analyze_frame(&whole, &abi, budget()).value;
    let wsite = caller_site(&whole, &wfr, &abi, call_addr(&whole)).unwrap();
    assert!(wsite.ret_full);
    let s = infer_signature(&empty, &efr, &abi, &[], &[wsite], budget()).value;
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Confirmed })
    );
}

/// `xmm0` после вызова на одном пути сливается φ с `xmm0` другого: φ, которого
/// никто не читает, — не чтение результата (`lua_pushnil` x64-Od выходил
/// `double`); φ, который читает операция, — чтение.
#[test]
fn a_call_result_merged_only_into_an_unread_phi_is_not_used() {
    let site_of = |read_after: bool| {
        let ssa = build(64, |a| {
            let mut g = a.create_label();
            let mut join = a.create_label();
            a.sub(rsp, 40)?;
            a.test(ecx, ecx)?;
            a.je(join)?;
            a.call(g)?;
            a.set_label(&mut join)?;
            if read_after {
                a.movq(rax, xmm0)?;
            } else {
                a.xor(eax, eax)?;
            }
            a.add(rsp, 40)?;
            a.ret()?;
            a.set_label(&mut g)?;
            a.ret()
        });
        let abi = Abi::for_bits(64);
        let fr = analyze_frame(&ssa, &abi, budget()).value;
        caller_site(&ssa, &fr, &abi, call_addr(&ssa)).unwrap().ret_used
    };
    assert_eq!(site_of(false), None, "φ xmm0 и rax после xor eax,eax никто не читает");
    assert_eq!(site_of(true), Some(ValueKind::Float));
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
    // Выход не «предположен» — его нет вовсе, и ограничивать уверенность
    // не за что: соглашение подтверждено, спорных параметров нет.
    assert_eq!(s.confidence, Confidence::Confirmed);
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

/// Входное значение — значение **того же** слота: `mov rbx, rcx; ret`
/// затирает `rbx` входным `rcx`, и `rbx` не сохранён, хотя до `ret` и
/// доходит значение с `Origin::Entry`.
#[test]
fn a_nonvolatile_clobbered_by_another_entry_value_is_not_preserved() {
    let ssa = build(64, |a| {
        a.mov(rbx, rcx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert!(!s.preserved.contains(&RBX), "{:?}", s.preserved);
    assert!(s.preserved.contains(&RSI), "нетронутый регистр сохранён");
    assert_eq!(s.count(), 1, "rcx прочитан — это параметр");
}

/// Возврат через `al`: слот собирается `Piece`-ом из прежней старшей части и
/// нового байта — ширина возврата 1.
#[test]
fn a_byte_return_is_one_byte_wide() {
    let ssa = build(64, |a| {
        a.mov(al, 1)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 1, confidence: Confidence::Hypothesis })
    );
}

/// x86 `edx:eax`: написана и старшая половина — возврат восьми байт.
#[test]
fn an_x86_long_long_return_is_eight_bytes() {
    let ssa = build(32, |a| {
        a.mov(eax, 1)?;
        a.mov(edx, 2)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(
        s.ret,
        Some(Return { kind: ValueKind::Int, size: 8, confidence: Confidence::Hypothesis })
    );
}

/// Позиция одна на оба регистровых файла: `rcx` и `xmm0` вместе — параметр 0
/// целый (свидетельства равной уверенности, побеждает первое).
#[test]
fn an_int_and_a_float_on_the_same_position_are_int() {
    let ssa = build(64, |a| {
        a.xorps(xmm0, xmm0)?;
        a.mov(rax, rcx)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.count(), 1);
    assert_eq!(s.params[0].kind, ValueKind::Int);
    assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
}

/// Исчерпание бюджета отнимает только список параметров: соглашение,
/// снятие и возврат, посчитанные до того, остаются.
#[test]
fn an_exhausted_budget_keeps_what_was_already_computed() {
    let abi = Abi::for_bits(64);
    let ssa = build(64, |a| {
        a.lea(eax, dword_ptr(rcx + rdx))?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    // Хватит на четыре обхода операций (определения; значения, доходящие
    // до операций, — R16; использования входных значений; выходы)
    // и на пару неволатильных регистров в `preserved`. Функция в один блок, фи
    // в ней нет, так что других трат ни у одного обхода нет.
    let ops: u64 = ssa.blocks.iter().map(|b| b.ops.len() as u64).sum();
    let tight = Budget { ops: 4 * ops + 2, ..budget() };
    let p = infer_signature(&ssa, &fr, &abi, &[], &[], tight);
    assert!(!p.done);
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted));
    let s = p.value;
    assert_eq!((s.convention, s.convention_confidence), (Convention::Win64, Confidence::Confirmed));
    assert_eq!(s.purge, 0);
    assert_eq!(s.ret.map(|r| r.kind), Some(ValueKind::Int), "возврат посчитан до обрыва");
    assert!(s.params.is_empty(), "полусобранные позиции — неверные, а не частичные");
    assert_eq!(s.confidence, Confidence::Unknown);
    assert!(s.preserved.is_empty() && !s.noreturn, "до чего не дошли — как у bottom");
    // С полным бюджетом та же функция даёт два подтверждённых параметра.
    let full = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(full.count(), 2);
}

/// Позиция за потолком — не параметр, а неверно прочитанный кадр: список
/// не растёт до гигабайта, причина названа диагностикой.
#[test]
fn a_parameter_position_past_the_ceiling_is_dropped_with_a_diagnostic() {
    let abi = Abi::for_bits(32);
    let ssa = build(32, |a| a.ret());
    let at = ssa.entry_addr;
    // Кадр собран руками: так `frame` называет слот `[esp + 4_000_004]` —
    // один прочитанный слот в обфусцированном коде.
    let far = Frame {
        rel: vec![Rel::Known(0)],
        slots: vec![Slot {
            offset: 4_000_004,
            size: 4,
            kind: SlotKind::Arg { index: 1_000_000 },
            reads: 1,
            writes: 0,
            indexed: false,
            maybe: false,
            reached: false,
        }],
        calls: Vec::new(),
        returns: vec![(at, Rel::Known(4))],
        tails: Vec::new(),
        purge: Some(0),
        balanced: true,
        realign: None,
        choices: Vec::new(),
        indexed: Vec::new(),
    };
    let p = infer_signature(&ssa, &far, &abi, &[], &[], budget());
    assert!(p.value.count() <= 64, "потолок: {}", p.value.count());
    assert!(p.value.params.is_empty(), "единственное свидетельство отброшено");
    assert!(!p.done);
    assert!(
        p.diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::FrameUnbalanced && d.message.contains("1000000")),
        "{:?}",
        p.diagnostics
    );
    // То же и для «числа параметров по `ret imm`»: `ret 4_000_000` не
    // делает миллион позиций.
    let huge = Frame { purge: Some(4_000_000), ..far };
    let p = infer_signature(&ssa, &huge, &abi, &[], &[], budget());
    assert_eq!(p.value.count(), 64);
    assert!(p.diagnostics.iter().any(|d| d.kind == DiagnosticKind::FrameUnbalanced));
}

// ── Задача 5b, R15: чтение байт слота выше ширины регистра — не чтение ────

/// x86: `mov ecx, 1; mov eax, ecx; ret` — `ecx` **записан**, а не прочитан на
/// входе: соглашение остаётся `Cdecl`, регистровых параметров нет.
///
/// Общий регистр лежит в слоте шириной восемь байт и в 32-битном режиме, а
/// `ecx` — четыре, поэтому `Builder::write_operand`, записывая `ecx`,
/// достраивает слот целиком: `SubPiece(reg[8]#0, 0x4)` для старшей половины
/// и `Piece`. Это единственное «чтение» входного `ecx` — и назвать байты
/// 4..8 в 32-битном режиме не может ни одна инструкция (восьмибайтовое имя
/// есть только у `R`-регистров). До R15 ядро считало его использованием, и
/// `three`/`four`/`five`/`six` из `calls-x86-Od` выходили `Fastcall`.
#[test]
fn writing_ecx_is_not_reading_it_on_entry() {
    let abi = Abi::for_bits(32);
    let ssa = build(32, |a| {
        a.mov(ecx, 1)?;
        a.mov(eax, ecx)?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.convention, Convention::Cdecl, "{:?}", s.params);
    assert_eq!(s.count(), 0, "{:?}", s.params);
}

/// Различающая пара к предыдущему: `mov eax, ecx; ret` читает **младшую**
/// половину входного `ecx` — это настоящее чтение регистра, и параметр
/// остаётся на месте.
#[test]
fn reading_the_low_half_of_ecx_is_still_a_parameter() {
    let abi = Abi::for_bits(32);
    let ssa = build(32, |a| {
        a.mov(eax, ecx)?;
        a.ret()
    });
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    // Только `ecx`: `thiscall` (для одного регистра — тот же контракт, что
    // `fastcall`), и `edx`, которого никто не читал, параметром не становится.
    assert_eq!(s.convention, Convention::Thiscall);
    assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
    assert_eq!(s.params[0].confidence, Confidence::Confirmed);
    assert_eq!(s.count(), 1, "{:?}", s.params);
}

/// R15 не трогает x64 — и это пинуется, а не рассуждается.
///
/// В восьмибайтовом слоте байтового смещения `>= 8` не бывает, поэтому на
/// 64 битах правило молчать обязано. `mov ecx, 1` (запись четырёх байт в
/// восьмибайтовый слот) на x64 не порождает даже достройки: запись
/// 32-битного имени обнуляет старшую половину, — а `movzx ecx, cl`
/// (запись одного байта) достройку порождает, и её `SubPiece` берёт байт 1,
/// то есть **ниже** `ptr`, так что использованием остаётся. Обе формы здесь
/// и проверены: параметр `rcx` подтверждён в каждой.
#[test]
fn on_x64_a_narrow_write_still_leaves_rcx_a_parameter() {
    let abi = Abi::for_bits(64);
    for (name, ssa) in [
        (
            "movzx",
            build(64, |a| {
                a.movzx(ecx, cl)?;
                a.mov(eax, ecx)?;
                a.ret()
            }),
        ),
        (
            "lea",
            build(64, |a| {
                a.lea(eax, dword_ptr(rcx + rdx))?;
                a.ret()
            }),
        ),
    ] {
        let fr = analyze_frame(&ssa, &abi, budget()).value;
        let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
        assert_eq!(s.convention, Convention::Win64, "{name}");
        assert!(s.count() >= 1, "{name}: {:?}", s.params);
        assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX), "{name}");
        assert_eq!(s.params[0].confidence, Confidence::Confirmed, "{name}");
    }
}

// ── Задача 5b, R16: φ учитывается, лишь если её выход читает операция ─────

/// Сборка пары «φ есть, читателя нет» / «φ есть, и её выход читают».
///
/// `mov eax, [esp+4]; test eax, eax; jz L; mov ecx, 1; L: …; ret` — у блока
/// `L` два предшественника с разными версиями `ecx`, и построитель заводит
/// по нему φ. Живой её делает `live_out_candidates`, куда попадает **каждый**
/// слот каждого блока, так что DCE её не снимает и без единого читателя.
fn x86_phi_over_ecx(read_back: bool) -> vect_ir::SsaFunc {
    build(32, move |a| {
        let mut l = a.create_label();
        a.mov(eax, dword_ptr(esp + 4))?;
        a.test(eax, eax)?;
        a.jz(l)?;
        a.mov(ecx, 1)?;
        a.set_label(&mut l)?;
        if read_back {
            a.mov(eax, ecx)?;
        }
        a.ret()
    })
}

/// φ, чей выход никакая операция не читает, использованием входного `ecx`
/// не является: соглашение остаётся `cdecl`.
#[test]
fn a_phi_no_operation_consumes_is_not_a_use_of_the_entry_register() {
    let abi = Abi::for_bits(32);
    let ssa = x86_phi_over_ecx(false);
    assert!(
        ssa.blocks.iter().any(|b| !b.phis.is_empty()),
        "проверять нечего: φ в функции нет\n{ssa}"
    );
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.convention, Convention::Cdecl, "{:?}\n{ssa}", s.params);
    assert!(s.params.iter().all(|p| matches!(p.loc, ParamLoc::Stack { .. })), "{:?}", s.params);
}

/// Та же φ, но её выход читает `mov eax, ecx`: значение входного `ecx`
/// доходит до настоящей операции, и это параметр.
#[test]
fn a_phi_whose_output_an_operation_reads_is_a_use_of_the_entry_register() {
    let abi = Abi::for_bits(32);
    let ssa = x86_phi_over_ecx(true);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.convention, Convention::Thiscall, "{:?}\n{ssa}", s.params);
    assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
    assert_eq!(s.params[0].confidence, Confidence::Confirmed);
}

// ── Задача 5b, R17: остаток чужого вызова — не то, что положил вызывающий ──

/// Остаток чужого вызова в аргументном регистре — не то, что положил
/// вызывающий.
///
/// `mov ecx, 1; call g; call g; ret`: у второй точки вызова все четыре
/// регистровые позиции Win64 перекрыты синтезированным результатом первого
/// вызова (`Origin::Call`). До R17 правило спрашивало лишь «не
/// `Origin::Entry`», и каждая точка вызова, кроме первой, «клала» все
/// четыре — отсюда пол в четыре позиции у `count()` всех функций
/// `calls-x64-Od`, кроме `zero`.
///
/// Позиции 1..3 (`rdx`/`r8`/`r9` и `xmm1`..`xmm3`) не кладутся: ни один из
/// них не регистр возврата. Позиция 0 — единственная, и она кладётся не
/// вопреки R17, а по его оговорке R18: `xmm0` — регистр возврата
/// вещественного рода, и отличить `f(g())` с `double` от «`g` вернул
/// ничего» по одной SSA нельзя. Свидетельство вызывающего — `Hypothesis`,
/// и эта широта ему по чину.
#[test]
fn a_volatile_register_left_over_by_a_previous_call_is_not_placed() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.mov(ecx, 1)?;
        a.call(g)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let calls = call_addrs(&ssa);
    assert_eq!(calls.len(), 2, "{calls:?}");

    let first = caller_site(&ssa, &fr, &abi, calls[0]).unwrap();
    assert_eq!(first.placed, vec![(0, ValueKind::Int)]);

    let second = caller_site(&ssa, &fr, &abi, calls[1]).unwrap();
    assert_eq!(second.placed, vec![(0, ValueKind::Float)], "позиции 1..3 — остаток");
}

/// На x86 оговорки R18 нет вовсе, и остаток не кладёт **ничего**: `ret_float`
/// у 32-битного ABI `None`, а `ret_int` (`eax`) не аргументный регистр —
/// аргументные `ecx`/`edx`. Та же пара вызовов, что и выше, чистый R17.
#[test]
fn on_x86_a_leftover_call_result_places_nothing_at_all() {
    let ssa = build(32, |a| {
        let mut g = a.create_label();
        a.mov(ecx, 1)?;
        a.call(g)?;
        a.call(g)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let calls = call_addrs(&ssa);
    assert_eq!(calls.len(), 2, "{calls:?}");
    // x86: регистр — в своём счёте (`placed_regs`), не стековая позиция 0.
    let first = caller_site(&ssa, &fr, &abi, calls[0]).unwrap();
    assert_eq!((first.placed, first.placed_regs), (vec![], vec![(0, ValueKind::Int)]));
    let second = caller_site(&ssa, &fr, &abi, calls[1]).unwrap();
    assert_eq!((second.placed, second.placed_regs), (vec![], vec![]));
}

/// x86, cdecl-цель: `edx`, посчитанный вызывающим для своих нужд, — не
/// второй параметр цели (`cond-x86-Od`: `imul edx,…; push edx; call
/// classify` давал `classify` второй параметр `[esp+8]`, и у `main`
/// аргумент «без определения»). Стековый аргумент — первый.
#[test]
fn on_x86_a_scratch_register_of_the_caller_is_no_cdecl_parameter() {
    let ssa = build(32, |a| {
        let mut g = a.create_label();
        a.mov(ecx, 1)?;
        a.mov(edx, 2)?;
        a.push(edx)?;
        a.call(g)?;
        a.add(esp, 4)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let site = caller_site(&ssa, &fr, &abi, call_addr(&ssa)).unwrap();
    assert_eq!(site.placed, vec![(0, ValueKind::Int)], "push edx — стековая позиция 0");
    assert_eq!(site.placed_regs, vec![(0, ValueKind::Int), (1, ValueKind::Int)]);
    // Цель без чтения регистров — cdecl: регистры вызывающего не в счёт.
    let callee = build(32, |a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.ret()
    });
    let cfr = analyze_frame(&callee, &abi, budget()).value;
    let s = infer_signature(&callee, &cfr, &abi, &[], &[site], budget()).value;
    assert_eq!(s.count(), 1, "{:?}", s.params);
}

// ── Задача 5b, R18: результат предыдущего вызова, оставленный в xmm0 ──────

/// `f(g())` с `double`: MSVC не трогает `xmm0` между вызовами, и результат
/// `g` **и есть** нулевой аргумент `f`.
///
/// На Win64 `float_args[0]` и `ret_float` — один и тот же варнод (`xmm0`),
/// поэтому версия, достигающая второго вызова, — синтезированный
/// `Origin::Call` первого. R17 сам по себе отбрасывал бы его как остаток
/// чужого вызова и терял настоящий аргумент; R18 — точная оговорка к нему.
#[test]
fn a_float_result_left_in_xmm0_by_the_previous_call_is_placed() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.call(g)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let calls = call_addrs(&ssa);
    assert_eq!(calls.len(), 2, "{calls:?}");

    // Первый вызов: перед ним вызова нет, класть нечего.
    assert_eq!(caller_site(&ssa, &fr, &abi, calls[0]).unwrap().placed, vec![]);
    // Второй: `xmm0` — регистр возврата вещественного рода и позиция 0.
    assert_eq!(caller_site(&ssa, &fr, &abi, calls[1]).unwrap().placed, vec![(0, ValueKind::Float)]);
}

/// Оговорка узкая: остаток чужого вызова в **не**-возвратном регистре
/// аргументом не становится, и запись между вызовами разрывает связь.
///
/// `sub rsp,40; call g; mov ecx, 7; call g; ret` — у второго вызова позиция
/// 0 подтверждена записью `rcx` (`Origin::Op`), значит род `Int`, а не
/// `Float`: правило `placed` выбирает целочисленный файл первым. То, что
/// `r8`/`r9` (позиции 2 и 3, тоже перекрытые результатом вызова, но не
/// возвратные) не попали в список, и есть отрицательная половина.
#[test]
fn a_call_result_in_a_non_return_register_is_still_not_placed() {
    let ssa = build(64, |a| {
        let mut g = a.create_label();
        a.sub(rsp, 40)?;
        a.call(g)?;
        a.mov(ecx, 7)?;
        a.call(g)?;
        a.add(rsp, 40)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let calls = call_addrs(&ssa);
    let placed = caller_site(&ssa, &fr, &abi, calls[1]).unwrap().placed;
    assert_eq!(placed, vec![(0, ValueKind::Int)], "{placed:?}");
}

// ── Задача 5b, R19: достройка слота не «настоящая операция» и за φ ────────

/// Цикл, каждый виток которого пишет `ecx` целиком, входного `ecx` не
/// читает — даже через φ на голове цикла.
///
/// `mov eax, [esp+4]; L: mov ecx, eax; dec eax; jnz L; ret`. У головы цикла
/// два предшественника, и построитель заводит φ по `ecx`: с одной стороны
/// входное значение, с другой — записанное в теле. Единственный потребитель
/// выхода этой φ — `SubPiece(выход, 4)`, старшая половина слота, которую
/// достраивает `write_operand` для `mov ecx, eax`. Младшую половину — само
/// значение `ecx` — не читает никто.
///
/// До R19 фильтр R15 работал только на прямых входах операций, а
/// `values_reaching_an_op` считал ту же достройку настоящей операцией, и
/// бухгалтерия ширины слота пролезала в счёт через φ. Так держались семь
/// из восемнадцати ложных `Fastcall` корпуса (`reverse_bits`, `popcount`,
/// `popcount_kernighan`).
#[test]
fn a_phi_consumed_only_by_the_slot_width_splice_is_not_a_use() {
    let abi = Abi::for_bits(32);
    let ssa = build(32, |a| {
        let mut l = a.create_label();
        a.mov(eax, dword_ptr(esp + 4))?;
        a.set_label(&mut l)?;
        a.mov(ecx, eax)?;
        a.dec(eax)?;
        a.jnz(l)?;
        a.ret()
    });
    assert!(
        ssa.blocks.iter().any(|b| !b.phis.is_empty()),
        "проверять нечего: φ в функции нет\n{ssa}"
    );
    let fr = analyze_frame(&ssa, &abi, budget()).value;
    let s = infer_signature(&ssa, &fr, &abi, &[], &[], budget()).value;
    assert_eq!(s.convention, Convention::Cdecl, "{:?}\n{ssa}", s.params);
    assert!(s.params.iter().all(|p| matches!(p.loc, ParamLoc::Stack { .. })), "{:?}", s.params);
}
