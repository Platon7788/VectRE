//! Перепись покрытия лифтера по всему образу — запросом.
//!
//! По всем блокам всех найденных функций, а не по входным: выборка по
//! прологам в конце A2 завысила долю SSE вдвое и не заметила `leave`.
//! Таблица — по `iced::Code`, а не по мнемонике: `imul r32, r/m32, imm8` и
//! `imul r/m32` — разные работы, и мнемоника их склеивает.
//!
//! Перепись — сумма (рулинг R5): [`function_census`] — запрос по функции,
//! он декодирует и поднимает инструкции её блоков и после патча исполняется
//! заново только у функций, чьи страницы тронуты; [`census`] складывает
//! блоки по `functions`, считая общий блок один раз, — дешёвый обход мемо.
//!
//! Граф — из запроса `cfg`; сами инструкции запрос декодирует и поднимает
//! по одной через [`PageSource`], а не берёт из `vir_low`: тому нужны
//! отказы по блокам, а переписи — `Code` и исход подъёма *каждой
//! инструкции* (интринсик считается отдельно), чего `LiftedFunc` не носит.
//! Подъём через `vir_low` был бы вторым подъёмом тех же байт ради тех же
//! чисел.

use std::collections::{BTreeMap, HashSet};

use iced_x86::{Code, Decoder, DecoderOptions, Instruction};
use vect_analysis::CodeSource;
use vect_lift::x86::X86Lifter;

use crate::queries::{Function, cfg, disassembler, functions};
use crate::{Db, ImageInput, PageSource};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub seen: usize,
    pub refused: usize,
    pub intrinsic: usize,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Census {
    pub functions: usize,
    pub blocks: usize,
    pub insns: usize,
    pub lifted: usize,
    pub intrinsic: usize,
    pub refused: usize,
    pub by_code: BTreeMap<Code, Tally>,
}

impl Census {
    /// Доля поднятого — честно и как интринсик вместе. Ноль на пустом образе.
    pub fn lifted_share(&self) -> f64 {
        if self.insns == 0 {
            return 0.0;
        }
        (self.lifted + self.intrinsic) as f64 / self.insns as f64
    }

    pub fn intrinsic_share(&self) -> f64 {
        if self.insns == 0 { 0.0 } else { self.intrinsic as f64 / self.insns as f64 }
    }

    /// Строки таблицы, по убыванию отказов, затем по имени.
    pub fn refusals(&self) -> Vec<(Code, Tally)> {
        let mut v: Vec<_> =
            self.by_code.iter().filter(|(_, t)| t.refused > 0).map(|(c, t)| (*c, *t)).collect();
        v.sort_by(|a, b| b.1.refused.cmp(&a.1.refused).then_with(|| a.0.cmp(&b.0)));
        v
    }

    pub fn intrinsics(&self) -> Vec<(Code, Tally)> {
        let mut v: Vec<_> =
            self.by_code.iter().filter(|(_, t)| t.intrinsic > 0).map(|(c, t)| (*c, *t)).collect();
        v.sort_by(|a, b| b.1.intrinsic.cmp(&a.1.intrinsic).then_with(|| a.0.cmp(&b.0)));
        v
    }
}

/// Перепись одного блока: сколько инструкций и как каждая поднялась.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct BlockCensus {
    pub insns: usize,
    pub lifted: usize,
    pub intrinsic: usize,
    pub refused: usize,
    pub by_code: BTreeMap<Code, Tally>,
}

/// Перепись одной функции: по блоку на каждый блок её CFG, в порядке графа,
/// с адресом начала — по нему [`census`] узнаёт блок, общий для двух
/// функций, и считает его один раз.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct FunctionCensus {
    pub blocks: Vec<(u64, BlockCensus)>,
}

/// Перепись функции `f`: декодировать и поднять каждую инструкцию каждого
/// блока её `cfg`.
#[salsa::tracked(returns(ref))]
pub fn function_census<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> FunctionCensus {
    let bits = img.parsed(db).bits();
    let dis = disassembler(bits);
    let lifter = X86Lifter::new(bits);
    let src = PageSource::new(db, img);
    let mut out = FunctionCensus::default();

    for (_, block) in cfg(db, img, f).blocks() {
        let mut b = BlockCensus::default();
        let mut at = block.start;
        while at < block.end {
            let Some(bytes) = src.bytes_at(at, dis.max_insn_len()) else { break };
            let bytes: &[u8] = &bytes;
            let decoded = dis.decode_at(bytes, at);

            // Тот же декодер, что внутри лифтера: `Code` нужен для
            // таблицы, а `Decoded` его не носит.
            let mut decoder = Decoder::with_ip(bits, bytes, at, DecoderOptions::NONE);
            let mut insn = Instruction::default();
            decoder.decode_out(&mut insn);
            let code = insn.code();

            b.insns += 1;
            let tally = b.by_code.entry(code).or_default();
            tally.seen += 1;

            let mut ir = vect_ir::FuncIr::new();
            match lifter.lift_bytes(bytes, at, &mut ir) {
                Ok(_) if has_intrinsic(&ir) => {
                    b.intrinsic += 1;
                    tally.intrinsic += 1;
                }
                Ok(_) => b.lifted += 1,
                Err(_) => {
                    b.refused += 1;
                    tally.refused += 1;
                }
            }

            at = decoded.next_addr();
            if at <= decoded.addr {
                break;
            }
        }
        out.blocks.push((block.start, b));
    }
    out
}

/// Снять перепись образа `img`: сложить [`function_census`] каждой функции
/// из `functions`.
///
/// Ручки функций создаются внутри запроса — по одной на вход из `functions`;
/// живут они ровно эту ревизию, и через ревизии их никто не держит.
#[salsa::tracked(returns(ref))]
pub fn census(db: &dyn Db, img: ImageInput) -> Census {
    let found = functions(db, img);
    let mut census = Census { functions: found.len(), ..Census::default() };
    let mut seen_blocks = HashSet::new();

    for &f in found {
        for (start, b) in &function_census(db, img, Function::new(db, f)).blocks {
            // Блок, общий для двух функций, считается один раз: перепись
            // считает инструкции образа, а не пути к ним.
            if !seen_blocks.insert(*start) {
                continue;
            }
            census.blocks += 1;
            census.insns += b.insns;
            census.lifted += b.lifted;
            census.intrinsic += b.intrinsic;
            census.refused += b.refused;
            for (code, t) in &b.by_code {
                let tally = census.by_code.entry(*code).or_default();
                tally.seen += t.seen;
                tally.intrinsic += t.intrinsic;
                tally.refused += t.refused;
            }
        }
    }
    census
}

/// Есть ли среди операций интринсик.
///
/// Инструкция с интринсиком считается поднятой, но отдельно: узел в IR
/// есть, семантики за ним нет, и смешивать его с честным подъёмом значило
/// бы отчитываться о том, чего стадия не делала.
fn has_intrinsic(ir: &vect_ir::FuncIr) -> bool {
    ir.ops().any(|(_, op)| matches!(op.code, vect_ir::OpCode::Intrinsic(_)))
}
