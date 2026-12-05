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
    Confidence, Region, Signature, Structured, SwitchArm, ValueKind, analyze_frame,
    build_structure, emit_c, eval_structure,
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
    assert!(
        d.diagnostics.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::IndirectUnresolved),
        "{:?}",
        d.diagnostics
    );
    assert!(d.text.contains("return ((uint32_t (*)(void))"), "{}", d.text);
    assert!(d.text.contains(")();"), "{}", d.text);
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
    assert!(d.text.contains("((void (*)(void))"), "{}", d.text);
    assert!(d.text.contains(")(); return;"), "{}", d.text);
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
    // T1: the reason says what it is — a tail jump whose target's parameters
    // nobody knows, not a label C lacks.
    let tail = format!("tail jump to {FAR:#x}: its parameters are unknown");
    assert!(
        d.diagnostics.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::IndirectUnresolved
            && d.message.contains(&tail)),
        "{:?}",
        d.diagnostics
    );
    assert!(
        d.text.contains(&format!("__vect_transfer_140001000((uintptr_t)(0x{FAR:X}));")),
        "{}",
        d.text
    );
    assert!(!d.text.contains("\n    return"), "{}", d.text);
}

/// `switch` с `case 5..=12` через таблицу со сдвигом: `edx = ecx - 5; if
/// (edx >u 7) default;` затем переход по слоту `edx`. x86 — таблица
/// абсолютных адресов (`jmp [edx*4 + table]`), x64 — таблица RVA, как у
/// MSVC (`mov ecx, [r8 + rdx*4 + rva]; add rcx, r8; jmp rcx`, `r8` — база
/// образа, здесь за 0x1000 до кода). Перед таблицей — пять слов-приманок (рука
/// `case 12`), как чужие данные перед таблицей в образе. `labels`: восемь
/// рук, `default`, начало приманок. `table` — адрес (x86) или RVA (x64).
fn offset_table_switch(
    a: &mut CodeAssembler,
    bits: u32,
    table: u32,
) -> Result<Vec<CodeLabel>, IcedError> {
    let mut cases: Vec<CodeLabel> = (0..8).map(|_| a.create_label()).collect();
    let mut default = a.create_label();
    let mut decoy = a.create_label();
    if bits == 32 {
        a.lea(edx, dword_ptr(ecx - 5))?;
    } else {
        // Таблицу RVA `recover_cfg` без базы образа не проходит; тела рук
        // становятся блоками функции через `bt r9d, i; jc case_i` (`r9 = 0`
        // в прогонах — не берутся).
        for (i, c) in cases.iter().enumerate() {
            a.bt(r9d, i as u32)?;
            a.jc(*c)?;
        }
        a.lea(edx, dword_ptr(rcx - 5))?;
    }
    a.cmp(edx, 7u32)?;
    a.ja(default)?;
    if bits == 32 {
        a.jmp(dword_ptr(edx * 4 + table))?;
    } else {
        a.mov(r8, origin(64) - 0x1000)?;
        a.mov(ecx, dword_ptr(r8 + rdx * 4 + table))?;
        a.add(rcx, r8)?;
        a.jmp(rcx)?;
    }
    for (i, c) in cases.iter_mut().enumerate() {
        a.set_label(c)?;
        a.mov(eax, 0x10 * (i as u32 + 1))?;
        a.ret()?;
    }
    a.set_label(&mut default)?;
    a.xor(eax, eax)?;
    a.ret()?;
    a.set_label(&mut decoy)?;
    cases.push(default);
    cases.push(decoy);
    Ok(cases)
}

/// Находка 30: число слотов — от константы сравнения (`edx >u 7` — восемь),
/// и слот `r` — значение сравниваемого `edx = ecx - 5`. Прежде граница
/// считалась в терминах базы `ecx` (`7 + 5`): на x64 читались 13 слотов от
/// `table - 20`, и приманки становились `case 0..4`; на x86 селектором был
/// весь 64-битный слот `rdx`.
fn offset_jump_table_reads_exactly_the_compared_range(bits: u32) {
    let base = origin(bits);
    // Слово таблицы: адрес (x86) или RVA от базы образа за 0x1000 до кода
    // (x64): RVA не влезает в disp8, и оба прохода сборки кодируют одинаково.
    let word = |ip: u64| if bits == 32 { ip as u32 } else { (ip - (base - 0x1000)) as u32 };
    let mut a = CodeAssembler::new(bits).unwrap();
    let labels = offset_table_switch(&mut a, bits, 0x1_0000).unwrap();
    a.dd(&[0; 13]).unwrap();
    let r = a.assemble_options(base, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).unwrap();
    let ip: Vec<u64> = labels.iter().map(|l| r.label_ip(l).unwrap()).collect();
    let table = word(ip[9]) + 20;
    let mut words = vec![word(ip[7]); 5];
    words.extend(ip[..8].iter().map(|&x| word(x)));
    let emit = move |a: &mut CodeAssembler| {
        offset_table_switch(a, bits, table)?;
        a.dd(&words)
    };
    let mut a = CodeAssembler::new(bits).unwrap();
    emit(&mut a).unwrap();
    let code = Slice { base, bytes: a.assemble(base).unwrap() };
    let ssa = build(bits, emit);
    let (high, st, _) = pipeline(&ssa, bits, Some(&code));

    // Ключ и начало первого блока руки. Ключи — восемь подряд (значения
    // `edx` 0..=7 или `ecx` 5..=12, смотря что стало селектором), и ключ `k`
    // ведёт в руку номер `k - первый`, а не в приманку.
    let arms: Vec<(i64, u64)> = st
        .regions
        .iter()
        .filter_map(|r| match r {
            Region::Switch { cases, .. } => Some(cases),
            _ => None,
        })
        .flatten()
        .flat_map(|(arm, body)| {
            let start = first_leaf(&st, *body).map_or(0, |b| high.block(b).expect("блок").start);
            let ks: Vec<i64> = match arm {
                SwitchArm::Dense(v) => vec![*v],
                SwitchArm::Range { lo, hi } => (*lo..=*hi).collect(),
                SwitchArm::Cluster(xs) => xs.clone(),
            };
            ks.into_iter().map(move |k| (k, start))
        })
        .collect();
    assert_eq!(arms.len(), 8, "x{bits}: восемь слотов, не 13: {arms:x?}\n{st:#?}");
    let first = arms.iter().map(|&(k, _)| k).min().unwrap();
    for &(k, start) in &arms {
        let i = usize::try_from(k - first).unwrap();
        assert!(i < 8, "x{bits}: ключ {k} вне восьми: {arms:x?}");
        assert_eq!(start, ip[i], "x{bits}: case {k}: рука {start:#x}, ждали {:#x}", ip[i]);
    }
    // C: селектор — 32-битное сравниваемое значение, не слот регистра.
    let d = emit_c(&high, &st, &signature(&Abi::for_bits(bits)), ssa.entry_addr, bits, None);
    assert!(d.text.contains("switch ("), "{}", d.text);

    let image = ImageMap::from_segments(vec![Segment {
        base: code.base,
        bytes: code.bytes.clone().into(),
        writable: false,
    }]);
    let eax_slot = Varnode::reg(0, 4);
    for x in (0u64..=16).chain([0xffff_ffff, 0x8000_0005, 0x1_0000_0006]) {
        let mut s = states()[0].clone();
        s.gp[1] = x;
        s.gp[9] = 0;
        let mut m_ssa = seed_machine(&s, bits, Some(&image));
        let mut m_tree = seed_machine(&s, bits, Some(&image));
        let a = m_ssa.run_ssa(&ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
        let b = eval_structure(&mut m_tree, &st, &high, ssa.entry_addr, ssa.end);
        assert_eq!(a, b, "x{bits} ecx={x:#x}: исход SSA {a:?}, дерево {b:?}");
        let (p, q) = (m_ssa.read(&eax_slot).unwrap(), m_tree.read(&eax_slot).unwrap());
        assert_eq!(p, q, "x{bits} ecx={x:#x}: eax SSA {p:#x}, дерево {q:#x}\n{st:#?}");
    }
}

#[test]
fn an_offset_jump_table_reads_exactly_the_compared_range_x86() {
    offset_jump_table_reads_exactly_the_compared_range(32);
}

#[test]
fn an_offset_jump_table_reads_exactly_the_compared_range_x64() {
    offset_jump_table_reads_exactly_the_compared_range(64);
}

/// Первый лист региона (обход в глубину).
fn first_leaf(st: &Structured, id: vect_decomp::RegionId) -> Option<vect_ir::BlockId> {
    match st.region(id) {
        Region::Leaf(b) => Some(*b),
        Region::Seq(xs) => xs.iter().find_map(|&x| first_leaf(st, x)),
        _ => None,
    }
}

/// Охрана `cl >u 7`, переход `jmp [ecx*4 + table]`; с `zext` перед ней —
/// `movzx ecx, cl`. `labels`: восемь рук, `default`, начало таблицы.
fn low_byte_table_switch(
    a: &mut CodeAssembler,
    table: u32,
    zext: bool,
) -> Result<Vec<CodeLabel>, IcedError> {
    let mut cases: Vec<CodeLabel> = (0..8).map(|_| a.create_label()).collect();
    let mut default = a.create_label();
    let mut tbl = a.create_label();
    if zext {
        a.movzx(ecx, cl)?;
    }
    a.cmp(cl, 7u32)?;
    a.ja(default)?;
    a.jmp(dword_ptr(ecx * 4 + table))?;
    for (i, c) in cases.iter_mut().enumerate() {
        a.set_label(c)?;
        a.mov(eax, 0x10 * (i as u32 + 1))?;
        a.ret()?;
    }
    a.set_label(&mut default)?;
    a.xor(eax, eax)?;
    a.ret()?;
    a.set_label(&mut tbl)?;
    cases.push(default);
    cases.push(tbl);
    Ok(cases)
}

/// Индекс слота обязан быть тем значением, что проверила охрана. `cl >u 7`
/// ограничивает младший байт, а `jmp [ecx*4 + table]` берёт весь `ecx`:
/// при `ecx = 0x103` процессор читает слот далеко за таблицей, и `switch
/// ((uint8_t)ecx)` с `case 3` — неправда; таблицы нет. После `movzx ecx,
/// cl` старшие байты — доказанно нули, и это та же таблица.
#[test]
fn a_table_indexed_by_more_than_the_guarded_byte_is_not_a_switch() {
    for zext in [false, true] {
        let base = origin(32);
        let mut a = CodeAssembler::new(32).unwrap();
        let labels = low_byte_table_switch(&mut a, 0x1_0000, zext).unwrap();
        a.dd(&[0; 8]).unwrap();
        let r =
            a.assemble_options(base, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS).unwrap();
        let ip: Vec<u32> = labels.iter().map(|l| r.label_ip(l).unwrap() as u32).collect();
        let (table, slots) = (ip[9], ip[..8].to_vec());
        let emit = move |a: &mut CodeAssembler| {
            low_byte_table_switch(a, table, zext)?;
            a.dd(&slots)
        };
        let mut a = CodeAssembler::new(32).unwrap();
        emit(&mut a).unwrap();
        let code = Slice { base, bytes: a.assemble(base).unwrap() };
        let ssa = build(32, emit);
        let (_, st, _) = pipeline(&ssa, 32, Some(&code));
        let switches: Vec<usize> = st
            .regions
            .iter()
            .filter_map(|r| match r {
                Region::Switch { cases, .. } => Some(cases.len()),
                _ => None,
            })
            .collect();
        if zext {
            assert_eq!(switches, vec![8], "movzx: таблица из восьми рук\n{st:#?}");
        } else {
            assert!(switches.is_empty(), "индекс шире охраны — не switch: {switches:?}\n{st:#?}");
        }
    }
}
