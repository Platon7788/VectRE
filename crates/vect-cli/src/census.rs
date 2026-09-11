//! Перепись покрытия лифтера по всему образу.
//!
//! По всем блокам всех найденных функций, а не по входным: выборка по
//! прологам в конце A2 завысила долю SSE вдвое и не заметила `leave`.
//! Таблица — по `iced::Code`, а не по мнемонике: `imul r32, r/m32, imm8` и
//! `imul r/m32` — разные работы, и мнемоника их склеивает.

use std::collections::{BTreeMap, HashSet};

use iced_x86::{Code, Decoder, DecoderOptions, Instruction};
use vect_analysis::{discover_functions, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

#[derive(Default, Debug, Clone, Copy)]
pub struct Tally {
    pub seen: usize,
    pub refused: usize,
    pub intrinsic: usize,
}

#[derive(Default, Debug)]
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

/// Снять перепись. `seeds` и `bounds` — как у `discover_functions`.
pub fn take(
    image: &Image,
    dis: &Disassembler,
    lifter: &X86Lifter,
    seeds: &[u64],
    bounds: &[(u64, u64)],
) -> Census {
    let found = discover_functions(image, dis, seeds, bounds);
    let mut census = Census { functions: found.len(), ..Census::default() };
    let mut seen_blocks = HashSet::new();

    for &f in &found {
        let limit = bounds.iter().find(|(b, _)| *b == f).map(|(_, e)| *e);
        let cfg = recover_cfg(image, dis, f, limit);
        for (_, block) in cfg.blocks() {
            // Блок, общий для двух функций, считается один раз: перепись
            // считает инструкции образа, а не пути к ним.
            if !seen_blocks.insert(block.start) {
                continue;
            }
            census.blocks += 1;
            let mut at = block.start;
            while at < block.end {
                let Some(bytes) = image.bytes_at(at, dis.max_insn_len()) else { break };
                let decoded = dis.decode_at(bytes, at);

                // Тот же декодер, что внутри лифтера: `Code` нужен для
                // таблицы, а `Decoded` его не носит.
                let mut decoder = Decoder::with_ip(image.bits(), bytes, at, DecoderOptions::NONE);
                let mut insn = Instruction::default();
                decoder.decode_out(&mut insn);
                let code = insn.code();

                census.insns += 1;
                let tally = census.by_code.entry(code).or_default();
                tally.seen += 1;

                let mut ir = vect_ir::FuncIr::new();
                match lifter.lift_bytes(bytes, at, &mut ir) {
                    Ok(_) if has_intrinsic(&ir) => {
                        census.intrinsic += 1;
                        tally.intrinsic += 1;
                    }
                    Ok(_) => census.lifted += 1,
                    Err(_) => {
                        census.refused += 1;
                        tally.refused += 1;
                    }
                }

                at = decoded.next_addr();
                if at <= decoded.addr {
                    break;
                }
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
