//! `CallInd` по таблице четырёх указателей → прямые `Call`.

use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, build_ssa_with_purges, lift_function, recover_cfg, run_passes};
use vect_decomp::high::{CallTarget, HighFunc, Stmt, build_high};
use vect_decomp::{Abi, Budget, Frame, Meter, Profile, Signature};
use vect_disasm::Disassembler;
use vect_ir::ImageHashMap;
use vect_ir::SsaFunc;
use vect_lift::x86::X86Lifter;

const ORIGIN: u64 = 0x1_4000_1000;

struct Slice {
    base: u64,
    bytes: Vec<u8>,
    /// Образ неизменяем (как `.text`/`.rdata`), иначе — как `.data`.
    read_only: bool,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }

    fn is_read_only(&self, addr: u64, len: u64) -> bool {
        self.read_only
            && addr >= self.base
            && addr.saturating_add(len) <= self.base + self.bytes.len() as u64
    }
}

fn budget() -> Budget {
    Budget::deterministic(Profile::Default)
}

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

/// Как собран индекс таблицы.
#[derive(Clone, Copy, PartialEq)]
enum Index {
    /// `mov eax, ecx; and eax, 3` — старшая половина `rax` обнулена.
    Masked32,
    /// `mov rax, rcx; and al, 3` — маска на младшем байте, старшие байты
    /// `rax` — мусор из `rcx`, и вызов читает `[rdx + rax*8]` по всему
    /// `rax`.
    MaskedLowByte,
}

/// Функция `tbl[x & 3](x)` с четырьмя целями и таблицей за ними; образ
/// (не)изменяем по `read_only`. Возвращает High, SSA, образ и цели.
fn table_call(index: Index, read_only: bool) -> (HighFunc, SsaFunc, Slice, [u64; 4]) {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut ind_a = a.create_label();
    let mut ind_b = a.create_label();
    let mut ind_c = a.create_label();
    let mut ind_d = a.create_label();
    let mut table = a.create_label();
    match index {
        Index::Masked32 => {
            a.mov(eax, ecx).expect("arg");
            a.and(eax, 3i32).expect("mask");
        }
        Index::MaskedLowByte => {
            a.mov(rax, rcx).expect("arg");
            a.and(al, 3i32).expect("mask");
        }
    }
    a.lea(rdx, ptr(table)).expect("table");
    a.call(qword_ptr(rdx + rax * 8)).expect("callind");
    a.ret().expect("ret");
    a.set_label(&mut ind_a).expect("a");
    a.mov(eax, ecx).expect("a");
    a.add(eax, eax).expect("a*2");
    a.ret().expect("a");
    a.set_label(&mut ind_b).expect("b");
    a.mov(eax, ecx).expect("b");
    a.add(eax, 11i32).expect("b+11");
    a.ret().expect("b");
    a.set_label(&mut ind_c).expect("c");
    a.mov(eax, ecx).expect("c");
    a.xor(eax, 0x55i32).expect("c^");
    a.ret().expect("c");
    a.set_label(&mut ind_d).expect("d");
    a.mov(eax, ecx).expect("d");
    a.sub(eax, 3i32).expect("d-3");
    a.ret().expect("d");
    a.set_label(&mut table).expect("tbl");
    a.db(&[0u8; 32]).expect("slots");
    let mut bytes = a.assemble(ORIGIN).expect("encodes");
    let table_off = bytes.len() - 32;
    let dis = Disassembler::new(64).expect("valid bitness");
    let mut starts = Vec::new();
    let mut addr = ORIGIN;
    let mut after_ret = false;
    let mut pos = 0usize;
    while pos < table_off {
        let d = dis.decode_at(&bytes[pos..], addr);
        if after_ret {
            starts.push(addr);
            after_ret = false;
        }
        if d.text == "ret" {
            after_ret = true;
        }
        pos += d.len as usize;
        addr = ORIGIN + pos as u64;
    }
    assert_eq!(starts.len(), 4, "четыре цели {starts:x?}");
    let starts = [starts[0], starts[1], starts[2], starts[3]];
    for (i, t) in starts.iter().enumerate() {
        let off = table_off + i * 8;
        bytes[off..off + 8].copy_from_slice(&t.to_le_bytes());
    }
    let code = Slice { base: ORIGIN, bytes, read_only };
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete(), "{:?}", lifted.refused);
    let mut ssa = build_ssa_with_purges(&lifted, &cfg, &lifter.layout(), &ImageHashMap::default())
        .expect("builds");
    run_passes(&mut ssa);
    ssa.validate().expect("valid SSA");
    let high = from_ssa(&ssa);
    (high, ssa, code, starts)
}

fn has_indirect(high: &HighFunc) -> bool {
    high.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| matches!(s, Stmt::Call { target: CallTarget::Indirect(_), .. }))
    })
}

fn has_direct(high: &HighFunc) -> bool {
    high.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| matches!(s, Stmt::Call { target: CallTarget::Direct(_), .. }))
    })
}

#[test]
fn callind_through_a_four_slot_table_becomes_direct_calls() {
    let (mut high, ssa, code, starts) = table_call(Index::Masked32, true);
    let before = high.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| matches!(s, Stmt::Call { target: CallTarget::Indirect(_), .. }))
    });
    assert!(before, "до deobf должен быть CallInd");
    let mut meter = Meter::new(budget());
    let diags = vect_deobf::deobf(&mut high, &ssa, Some(&code), &mut meter);
    assert!(diags.iter().any(|d| d.message.contains("recovered")), "diags={diags:?}");
    let mut found = 0usize;
    for t in starts {
        if high.blocks.iter().any(|b| {
            b.stmts
                .iter()
                .any(|s| matches!(s, Stmt::Call { target: CallTarget::Direct(a), .. } if *a == t))
        }) {
            found += 1;
        }
    }
    assert_eq!(found, 4, "прямые Call на {starts:x?}");
    // DEOBF-5: исходный косвенный вызов остаётся рукой по умолчанию — ровно
    // один, и в его блок ведёт только «иначе» последнего сравнения.
    let indirect: Vec<_> = high
        .blocks
        .iter()
        .filter(|b| {
            b.stmts.iter().any(|s| matches!(s, Stmt::Call { target: CallTarget::Indirect(_), .. }))
        })
        .collect();
    assert_eq!(indirect.len(), 1, "одна рука по умолчанию");
    let default = indirect[0].id;
    let into_default: Vec<_> = high.blocks.iter().filter(|b| b.succs.contains(&default)).collect();
    assert_eq!(into_default.len(), 1);
    assert!(matches!(
        into_default[0].stmts.last(),
        Some(Stmt::Branch { cond: Some(_), fall: Some(f), .. }) if *f == default
    ));
    // DEOBF-8: синтетические блоки не делят начало с настоящими.
    let mut seen = std::collections::HashSet::new();
    for b in &high.blocks {
        assert!(seen.insert(b.start), "два блока с началом {:#x}", b.start);
    }
}

/// DEOBF-5: без маски индекса граница таблицы не доказана — вызов остаётся
/// косвенным, а не раскрывается в «четыре слота наугад».
#[test]
fn callind_without_a_proven_bound_is_left_alone() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut table = a.create_label();
    a.mov(eax, ecx).expect("arg");
    a.lea(rdx, ptr(table)).expect("table");
    a.call(qword_ptr(rdx + rax * 8)).expect("callind");
    a.ret().expect("ret");
    a.set_label(&mut table).expect("tbl");
    a.db(&[0u8; 32]).expect("slots");
    let mut bytes = a.assemble(ORIGIN).expect("encodes");
    let table_off = bytes.len() - 32;
    for i in 0..4u64 {
        let off = table_off + i as usize * 8;
        bytes[off..off + 8].copy_from_slice(&(ORIGIN + i).to_le_bytes());
    }
    let code = Slice { base: ORIGIN, bytes, read_only: true };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa_with_purges(&lifted, &cfg, &lifter.layout(), &ImageHashMap::default())
        .expect("builds");
    run_passes(&mut ssa);
    let mut high = from_ssa(&ssa);
    let mut meter = Meter::new(budget());
    let diags = vect_deobf::deobf(&mut high, &ssa, Some(&code), &mut meter);
    assert!(!diags.iter().any(|d| d.message.contains("recovered")), "diags={diags:?}");
    assert!(!high.blocks.iter().any(|b| {
        b.stmts.iter().any(|s| matches!(s, Stmt::Call { target: CallTarget::Direct(_), .. }))
    }));
}

/// RV-H (4): таблица в записываемой памяти (`.data`) — программа могла её
/// переписать. Вызов остаётся косвенным, цели — только кандидаты в
/// диагностике.
#[test]
fn a_table_in_writable_memory_is_only_annotated() {
    let (mut high, ssa, code, starts) = table_call(Index::Masked32, false);
    let before = high.blocks.clone();
    let mut meter = Meter::new(budget());
    let diags = vect_deobf::deobf(&mut high, &ssa, Some(&code), &mut meter);
    assert!(!diags.iter().any(|d| d.message.contains("recovered")), "diags={diags:?}");
    let note = diags
        .iter()
        .find(|d| d.kind == vect_decomp::DiagnosticKind::IndirectUnresolved)
        .unwrap_or_else(|| panic!("no candidate note: {diags:?}"));
    assert!(note.message.contains("writable"), "{}", note.message);
    for t in starts {
        assert!(note.message.contains(&format!("{t:#x}")), "{}", note.message);
    }
    assert_eq!(high.blocks, before, "CFG rewritten from a writable table");
    assert!(has_indirect(&high) && !has_direct(&high));
}

/// RV-H (4): маска на младшем байте, старшие байты индекса — мусор
/// (`Piece(hi, al & 3)`). `Peel::Low` снимал `Piece`, и четыре слота
/// «доказывались», хотя вызов читает `[table + rax*8]` по всему `rax`.
#[test]
fn a_mask_on_the_low_byte_does_not_bound_the_whole_index() {
    let (mut high, ssa, code, _) = table_call(Index::MaskedLowByte, true);
    let before = high.blocks.clone();
    let mut meter = Meter::new(budget());
    let diags = vect_deobf::deobf(&mut high, &ssa, Some(&code), &mut meter);
    assert!(!diags.iter().any(|d| d.message.contains("recovered")), "diags={diags:?}");
    assert_eq!(high.blocks, before);
    assert!(has_indirect(&high) && !has_direct(&high));
}
