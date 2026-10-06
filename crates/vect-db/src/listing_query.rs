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
use vect_ir::Cfg;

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
///
/// **Не запрос salsa, а вычисление по запросу** (слой L2 модели памяти,
/// `docs/architecture/2026-09-25-memory-model.md`). Листинг — представление:
/// текст и байты каждой инструкции, ~150 байт на инструкцию. Мемо salsa
/// жило бы до конца сеанса — в UI ревизии не сменяются, и `lru` salsa
/// (вытеснение только на новой ревизии) его бы не освободил. На
/// обфусцированном L2.exe (31 914 функций, 42,7 млн инструкций в листингах
/// из-за перекрытия CFG) мемо листингов держали 5,8 из 6,8 ГБ базы после
/// автоанализа. Теперь листинг строится из мемо [`cfg()`] (L1) и страниц — детерминированно, тем же кодом — и отдаётся владельцу;
/// повторные обращения в одном проходе кэширует вызывающий (сборка чанка
/// листинга в `vect-ui`). Зависимости те же: читатель внутри запроса
/// зависит от `cfg` и страниц, как и раньше через мемо.
pub fn listing<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Listing {
    listing_in(db, img, f, 0..u64::MAX)
}

/// Часть листинга `f` в адресах `range`: блоки CFG, пересекающие `range`,
/// и в них — только инструкции с адресом в `range` (границы блоков и
/// преемники — целиком, как у [`listing`]). Инструкции блока до `range`
/// разбираются без текста — ради длины: x86 читается только от начала блока.
///
/// Работа — O(блоков + инструкций блоков, задевающих `range`), а не
/// O(функции): сборке чанка листинга в UI нужны инструкции у границы чанка
/// и в окне, а функция обфусцированного кода покрывает десятки тысяч
/// инструкций. `listing_in(.., 0..u64::MAX)` — ровно [`listing`].
pub fn listing_in<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    range: std::ops::Range<u64>,
) -> Listing {
    let _prof = prof_core::profile_scope!("db::listing_in", "{:#x}", f.entry(db));
    listing_in_cfg(db, img, cfg(db, img, f), range)
}

/// [`listing_in`] по готовому CFG `graph` — тот же обход и тот же текст.
/// MEM-1b: листинг до фактов образа рисует
/// [`crate::queries::local_cfg`] — без ожидания `noreturn_functions` всего
/// образа.
pub fn listing_in_cfg(
    db: &dyn Db,
    img: ImageInput,
    graph: &Cfg,
    range: std::ops::Range<u64>,
) -> Listing {
    let dis = disassembler(img.parsed(db).bits());
    let src = PageSource::new(db, img);
    let mut blocks = Vec::new();

    for (_, block) in graph.blocks() {
        if block.end <= range.start || block.start >= range.end {
            continue;
        }
        let mut insns = Vec::new();
        let mut at = block.start;
        while at < block.end && at < range.end {
            // Инструкция у границы секции может не поместиться целиком —
            // тогда байт для разбора нет, и это конец обхода, не ошибка.
            let Some(bytes) = src.bytes_at(at, dis.max_insn_len()) else { break };
            let bytes: &[u8] = &bytes;
            let next = if at < range.start {
                dis.decode_insn(bytes, at).next_addr()
            } else {
                let decoded = dis.decode_at(bytes, at);
                let len = usize::from(decoded.len).min(bytes.len());
                let next = decoded.next_addr();
                insns.push(Insn { addr: at, bytes: bytes[..len].to_vec(), text: decoded.text });
                next
            };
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
