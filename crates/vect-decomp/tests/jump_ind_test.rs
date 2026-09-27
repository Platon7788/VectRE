//! RV-G (ревью, находка 8): косвенный переход `BranchInd` — не `return`.
//!
//! Раньше High записывал `jmp [table + i*4]` как `Stmt::Return { dest }`, и
//! выход из SSA считал блок таблицы `switch` возвратом: ставил туда копию
//! `ret = eax` (модель «последняя запись слота»), а у хвостового перехода
//! через указатель печатал `return ret;` со значением, которого нет. Теперь
//! это `Stmt::JumpInd`: таблица — `switch`, хвостовой переход — вызов цели.

mod common;
use common::{Slice, budget, build, origin};
use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, ImageMap, seed_machine};
use vect_decomp::abi::Abi;
use vect_decomp::high::{HighFunc, Stmt, build_high};
use vect_decomp::out_of_ssa::{OutOfSsa, c_semantics, out_of_ssa};
use vect_decomp::{
    Confidence, Region, Signature, Structured, ValueKind, analyze_frame, build_structure, emit_c,
    eval_structure,
};
use vect_ir::{SsaFunc, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{Segment, Stop};

/// `switch (ecx) { 0: 10; 1: 20; 2: 30; default: 0 }` через таблицу
/// абсолютных адресов (x86): `eax = ecx` до перехода, чтобы у регистра
/// возврата в блоке таблицы было определение — прежний `Return` дал бы
/// копию `ret = eax` именно там.
fn table_switch(a: &mut CodeAssembler, table: u32) -> Result<[CodeLabel; 4], IcedError> {
    let mut cases = [a.create_label(), a.create_label(), a.create_label()];
    let mut default = a.create_label();
    let mut tbl = a.create_label();
    a.mov(eax, ecx)?;
    a.cmp(ecx, 2u32)?;
    a.ja(default)?;
    a.jmp(dword_ptr(ecx * 4 + table))?;
    for (c, v) in cases.iter_mut().zip([10u32, 20, 30]) {
        a.set_label(c)?;
        a.mov(eax, v)?;
        a.ret()?;
    }
    a.set_label(&mut default)?;
    a.xor(eax, eax)?;
    a.ret()?;
    a.set_label(&mut tbl)?;
    Ok([cases[0], cases[1], cases[2], tbl])
}

/// Два прохода: адреса меток, затем таблица с ними. Ответ — SSA и байты
/// кода (построитель читает таблицу `switch` из образа).
fn table_ssa() -> (SsaFunc, Slice) {
    let base = origin(32);
    let mut a = CodeAssembler::new(32).unwrap();
    let labels = table_switch(&mut a, 0).unwrap();
    a.dd(&[0, 0, 0]).unwrap();
    let r = a.assemble_options(base, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).unwrap();
    let ip: Vec<u32> = labels.iter().map(|l| r.label_ip(l).unwrap() as u32).collect();
    let (slots, table) = ([ip[0], ip[1], ip[2]], ip[3]);
    let emit = move |a: &mut CodeAssembler| {
        table_switch(a, table)?;
        a.dd(&slots)
    };
    let mut a = CodeAssembler::new(32).unwrap();
    emit(&mut a).unwrap();
    let code = Slice { base, bytes: a.assemble(base).unwrap() };
    (build(32, emit), code)
}

/// В тексте есть переменная значения возврата `ret` (выход из SSA).
fn names_ret(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| w == "ret")
}

fn signature(abi: &Abi) -> Signature {
    let mut sig = Signature::bottom(abi);
    sig.ret = Some(vect_decomp::Return {
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    sig
}

fn pipeline(ssa: &SsaFunc, bits: u32, code: Option<&Slice>) -> (HighFunc, Structured, Signature) {
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let sig = signature(&abi);
    let high = build_high(ssa, &frame, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let code = code.map(|c| c as &dyn vect_analysis::CodeSource);
    let st = build_structure(&high.value, Some(ssa), code, budget());
    assert!(st.done, "{:?}", st.diagnostics);
    (high.value, st.value, sig)
}

/// Выход из SSA и его модель C против SSA на `ecx = 0..5`: исход и — если
/// функция вернулась (`ret`, не хвостовой переход) — EAX. У хвостового
/// перехода C регистров не хранит: значение вернёт цель. `code` — байты
/// образа в машине (таблица `switch` читается из них).
fn lowered_matches_ssa(
    ssa: &SsaFunc,
    high: &HighFunc,
    st: &Structured,
    bits: u32,
    code: Option<&Slice>,
) -> OutOfSsa {
    let abi = Abi::for_bits(bits);
    let o = out_of_ssa(high, st, &abi, Some(abi.ret_int), ssa.entry_addr);
    let c = c_semantics(&o, &abi, Some(abi.ret_int)).expect("пролог ставится");
    let ret_slot = Varnode::reg(0, 4);
    for n in 0..5u64 {
        let mut s = states()[0].clone();
        s.gp[1] = n;
        let image = code.map(|c| {
            ImageMap::from_segments(vec![Segment {
                base: c.base,
                bytes: c.bytes.clone().into(),
                writable: false,
            }])
        });
        let mut m_ssa = seed_machine(&s, bits, image.as_ref());
        let mut m_c = seed_machine(&s, bits, image.as_ref());
        // Вернулась — ушла на адрес возврата со стека, а не в функцию.
        let ret_addr = m_ssa.read(&Varnode::ram(oracle2::STACK, (bits / 8) as u16)).ok();
        let a = m_ssa.run_ssa(ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
        let b = eval_structure(&mut m_c, st, &c, ssa.entry_addr, ssa.end);
        assert!(matches!(a, Ok(Stop::Left(_) | Stop::Exit)), "n={n}: SSA {a:?}");
        assert_eq!(a, b, "n={n}: исход SSA {a:?}, модель C {b:?}");
        if matches!(a, Ok(Stop::Left(t)) if Some(t) == ret_addr) {
            let (x, y) = (m_ssa.read(&ret_slot).unwrap(), m_c.read(&ret_slot).unwrap());
            assert_eq!(x, y, "n={n}: eax SSA {x:#x}, модель C {y:#x}");
        }
    }
    o
}

/// Блок таблицы кончается `JumpInd` (не `Return`), дерево — `switch` с этим
/// блоком в `dispatch`, выход из SSA не считает его возвратом: значения
/// возврата — только у блоков с настоящим `ret`, копий `ret = …` и
/// диагностик нет, модель C совпадает с SSA на каждой руке и на `default`.
#[test]
fn a_jump_table_block_is_a_switch_dispatch_not_a_return() {
    let (ssa, code) = table_ssa();
    let (high, st, sig) = pipeline(&ssa, 32, Some(&code));
    let table: Vec<_> = high
        .blocks
        .iter()
        .filter(|b| matches!(b.stmts.last(), Some(Stmt::JumpInd { .. })))
        .collect();
    assert_eq!(table.len(), 1, "один блок таблицы: {:#?}", high.blocks);
    assert_eq!(table[0].succs.len(), 3, "три руки — преемники по таблице");
    assert!(
        high.blocks.iter().all(|b| {
            !b.stmts.iter().any(|s| matches!(s, Stmt::Return { .. })) || b.succs.is_empty()
        }),
        "`Return` только без преемников: {:#?}",
        high.blocks
    );
    let dispatch = st.regions.iter().find_map(|r| match r {
        Region::Switch { dispatch, .. } => Some(*dispatch),
        _ => None,
    });
    assert_eq!(dispatch, Some(Some(table[0].id)), "switch с блоком таблицы: {st:#?}");

    let o = lowered_matches_ssa(&ssa, &high, &st, 32, Some(&code));
    assert!(o.diagnostics.is_empty(), "{:?}", o.diagnostics);
    assert!(!o.returns.contains_key(&table[0].id), "блок таблицы — не возврат: {:?}", o.returns);
    for b in o.returns.keys() {
        let blk = high.block(*b).expect("блок");
        assert!(blk.stmts.iter().any(|s| matches!(s, Stmt::Return { .. })), "{b:?}");
    }

    let d = emit_c(&high, &st, &sig, ssa.entry_addr, 32, None);
    assert!(d.diagnostics.is_empty(), "{:?}\n{}", d.diagnostics, d.text);
    assert!(d.text.contains("switch ("), "{}", d.text);
    assert!(!names_ret(&d.text), "копии значения возврата нет:\n{}", d.text);
    assert!(!d.text.contains("goto"), "{}", d.text);
}

/// Хвостовой переход через указатель (`jmp rax`, преемников нет) уходит из
/// функции: C печатает вызов цели и возвращает её результат, а не `return
/// ret;` с регистром на момент перехода. Модель C уходит туда же, что SSA.
#[test]
fn a_tail_jump_through_a_pointer_prints_a_tail_call_not_a_return() {
    let ssa = build(64, |a| {
        a.mov(eax, 7u32)?;
        a.lea(rdx, qword_ptr(rcx + 0x5000))?;
        a.jmp(rdx)
    });
    let (high, st, sig) = pipeline(&ssa, 64, None);
    assert!(
        high.blocks.iter().flat_map(|b| &b.stmts).all(|s| !matches!(s, Stmt::Return { .. })),
        "`ret` в функции нет: {:#?}",
        high.blocks
    );
    assert!(
        high.blocks.iter().flat_map(|b| &b.stmts).any(|s| matches!(s, Stmt::JumpInd { .. })),
        "{:#?}",
        high.blocks
    );
    let o = lowered_matches_ssa(&ssa, &high, &st, 64, None);
    assert!(o.returns.is_empty(), "возвратов нет: {:?}", o.returns);
    assert!(o.diagnostics.is_empty(), "{:?}", o.diagnostics);
    let d = emit_c(&high, &st, &sig, ssa.entry_addr, 64, None);
    assert!(d.diagnostics.is_empty(), "{:?}\n{}", d.diagnostics, d.text);
    assert!(d.text.contains("return ((uint32_t (*)())("), "{}", d.text);
    assert!(d.text.contains("))();"), "{}", d.text);
    assert!(!names_ret(&d.text), "{}", d.text);
}

/// Void-функция: хвостовой вызов без `return` значения.
#[test]
fn a_void_tail_jump_calls_then_returns() {
    let ssa = build(64, |a| a.jmp(rcx));
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = Signature::bottom(&abi);
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let d = emit_c(&high, &st, &sig, ssa.entry_addr, 64, None);
    assert!(d.text.contains("((void (*)())("), "{}", d.text);
    assert!(d.text.contains("))(); return;"), "{}", d.text);
}

/// Прямой `jmp` на адрес вне функции (блока там нет) — уход `leave`, не
/// `Return`: ни значения возврата у выхода из SSA, ни `return <адрес>;` в
/// C; модель C уходит туда же, что SSA.
#[test]
fn a_direct_jump_out_of_the_function_is_a_leave_not_a_return() {
    const FAR: u64 = common::ORIGIN + 0x10_0000;
    let ssa = build(64, |a| {
        a.mov(eax, 7u32)?;
        a.jmp(FAR)
    });
    let (high, st, sig) = pipeline(&ssa, 64, None);
    let stmts: Vec<&Stmt> = high.blocks.iter().flat_map(|b| &b.stmts).collect();
    assert!(!stmts.iter().any(|s| matches!(s, Stmt::Return { .. })), "{stmts:#?}");
    assert!(
        stmts.iter().any(|s| matches!(s, Stmt::Branch { cond: None, leave: Some(FAR), .. })),
        "{stmts:#?}"
    );
    assert!(
        st.regions.iter().any(|r| matches!(r, Region::JumpInd { .. })),
        "уход на константу адреса — JumpInd: {st:#?}"
    );
    let o = lowered_matches_ssa(&ssa, &high, &st, 64, None);
    assert!(o.returns.is_empty(), "{:?}", o.returns);
    assert!(o.diagnostics.is_empty(), "{:?}", o.diagnostics);
    let d = emit_c(&high, &st, &sig, ssa.entry_addr, 64, None);
    assert!(d.diagnostics.is_empty(), "{:?}\n{}", d.diagnostics, d.text);
    assert!(d.text.contains(&format!("goto *({FAR});")), "{}", d.text);
    assert!(!d.text.contains("return"), "{}", d.text);
}
