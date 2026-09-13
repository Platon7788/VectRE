//! Листинг функции — запросом: инструкции каждого блока её CFG с адресом,
//! байтами и текстом.
//!
//! Обход блока — тот же, что у `vect_print::vir` и у [`function_census`]
//! (`bytes_at(at, max_insn_len)` → `decode_at` → `next_addr`, обрыв при
//! `at <= decoded.addr`): текст — `Decoded::text`, и потому строка листинга
//! слово в слово та, что печатает `vectre vir`. Байты — из страниц через
//! [`PageSource`], так что после патча листинг пересчитывается только у
//! функций, чьи страницы тронуты.
//!
//! [`function_census`]: crate::function_census

use vect_analysis::CodeSource;

use crate::queries::{Function, cfg, disassembler};
use crate::{Db, ImageInput, PageSource};

/// Одна инструкция: адрес, её байты (ровно `len` штук) и текст NASM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub text: String,
}

/// Блок листинга: полуинтервал `[start, end)` CFG, его инструкции по
/// возрастанию адреса и адреса начала блоков-преемников — в порядке
/// `BasicBlock::succs` (взятая ветвь, затем проваливание).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingBlock {
    pub start: u64,
    pub end: u64,
    pub insns: Vec<Insn>,
    pub succs: Vec<u64>,
}

/// Листинг функции: блоки по возрастанию `start`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    pub blocks: Vec<ListingBlock>,
}

/// Листинг функции `f` по её `cfg`.
///
/// Блоки — по возрастанию `start`, а не в порядке арены CFG: читателю
/// листинга нужен адресный порядок, а порядок арены — порядок обнаружения.
#[salsa::tracked(returns(ref))]
pub fn listing<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Listing {
    let dis = disassembler(img.parsed(db).bits());
    let src = PageSource::new(db, img);
    let graph = cfg(db, img, f);
    let mut blocks = Vec::with_capacity(graph.len());

    for (_, block) in graph.blocks() {
        let mut insns = Vec::new();
        let mut at = block.start;
        while at < block.end {
            // Инструкция у границы секции может не поместиться целиком —
            // тогда байт для разбора нет, и это конец обхода, не ошибка.
            let Some(bytes) = src.bytes_at(at, dis.max_insn_len()) else { break };
            let decoded = dis.decode_at(bytes, at);
            let len = usize::from(decoded.len).min(bytes.len());
            let next = decoded.next_addr();
            insns.push(Insn { addr: at, bytes: bytes[..len].to_vec(), text: decoded.text });
            if next <= at {
                break;
            }
            at = next;
        }
        let succs = block.succs.iter().map(|s| graph.block(*s).start).collect();
        blocks.push(ListingBlock { start: block.start, end: block.end, insns, succs });
    }
    blocks.sort_by_key(|b| b.start);
    Listing { blocks }
}
