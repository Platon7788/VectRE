//! Подъём функции целиком: каждый блок CFG — диапазон операций в одной
//! арене, блоки по возрастанию адреса, чтобы `Machine::run` мог разбирать
//! цели переходов двоичным поиском по адресу.

use vect_disasm::Disassembler;
use vect_ir::{BlockId, Cfg, FuncIr};
use vect_lift::x86::X86Lifter;
use vect_lift::{LiftError, Lifter as _};

use crate::CodeSource;

/// Инструкция, которую лифтер отказался поднимать, — с адресом и блоком, где
/// она встретилась.
///
/// Отдельная структура, а не голый `LiftError`: без адреса и блока отказ
/// нечем показать пользователю, а `census` уже доказал, что «сколько
/// отказов» без «где именно» никого не убеждает.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub block: BlockId,
    pub addr: u64,
    pub error: LiftError,
}

/// Функция, поднятая в VIR-Low целиком.
///
/// `entry` и `end` — не производные `ir`, а копия границ CFG: `Machine::run`
/// решает, вышло ли управление за функцию, по числу, а не по обходу арены.
#[derive(Debug, PartialEq, Eq)]
pub struct LiftedFunc {
    pub ir: FuncIr,
    pub refused: Vec<Refusal>,
    pub entry: u64,
    /// Максимальный `block.end` по CFG — то есть `exit` для
    /// `Machine::run`/`run_ssa`: переход на этот адрес — обычный выход из
    /// функции, а переход выше него — уход за её пределы.
    pub end: u64,
    /// Режим лифтера — 64 или 32. Его спрашивает построитель SSA: что вызов
    /// портит и на сколько вызываемый двигает стек, у режимов разное.
    pub bits: u32,
}

impl LiftedFunc {
    /// Поднялась ли каждая инструкция каждого блока.
    pub fn is_complete(&self) -> bool {
        self.refused.is_empty()
    }
}

/// Поднять функцию `cfg` целиком.
///
/// Блоки обходятся по возрастанию `start`, а не в порядке `cfg.blocks()`:
/// последний зависит от порядка обнаружения при рекурсивном спуске, а
/// `FuncIr::add_block` требует непересекающихся диапазонов по возрастанию —
/// то же требование, которым живёт двоичный поиск цели перехода по адресу.
///
/// Отказ лифтера на инструкции не останавливает подъём: он записывается в
/// [`Refusal`], а обход блока продолжается со следующей инструкции — так же,
/// как `vir` в `vect-cli` печатает отказ и идёт дальше.
///
/// Блок, начинающийся внутри инструкции предыдущего (переход в середину
/// инструкции: патч байта, обфускация, данные под видом кода), — тоже
/// отказ, а не паника арены: такой блок в `FuncIr` не кладётся, а функция
/// честно поднята не целиком.
pub fn lift_function(
    code: &dyn CodeSource,
    dis: &Disassembler,
    cfg: &Cfg,
    lifter: &X86Lifter,
) -> LiftedFunc {
    let mut ir = FuncIr::new();
    let mut refused = Vec::new();

    let mut order: Vec<_> = cfg.blocks().collect();
    order.sort_by_key(|(_, b)| b.start);

    let entry = cfg.entry().map_or(0, |e| cfg.block(e).start);
    let end = order.iter().map(|(_, b)| b.end).max().unwrap_or(entry);

    let mut prev_end = 0u64;
    for (id, block) in order {
        if block.start < prev_end {
            refused.push(Refusal {
                block: id,
                addr: block.start,
                error: LiftError::Unsupported(format!(
                    "блок {:#x}..{:#x} начинается внутри инструкции предыдущего",
                    block.start, block.end
                )),
            });
            continue;
        }
        prev_end = block.end;
        let first = ir.len();
        let mut at = block.start;
        while at < block.end {
            // Запрашивать ровно `max_insn_len()` байт нельзя: граница блока
            // (а у последнего блока функции — граница `CodeSource`) может
            // оказаться ближе, чем максимальная длина инструкции, и тогда
            // честный запрос вернёт `None`, хотя все байты самой инструкции
            // на месте. Блок режется по границам уже разобранных инструкций
            // (см. `recover_cfg`), так что инструкция целиком укладывается в
            // `[at, block.end)` — большего, чем этот остаток, декодеру и не
            // нужно.
            //
            // Инструкция у границы `CodeSource` (не блока) может не
            // поместиться целиком и в этот остаток — тогда байт для разбора
            // просто нет, и это конец блока, а не отказ: см. `vir` в
            // `vect-cli`.
            let want =
                dis.max_insn_len().min(usize::try_from(block.end - at).unwrap_or(usize::MAX));
            let Some(bytes) = code.bytes_at(at, want) else { break };

            // Индекс до вызова лифтера: у некоторых инструкций часть операций
            // (например, вычисление адреса операнда) выдаётся до того, как
            // обнаруживается операнд, которого модель не знает. `truncate`
            // отменяет именно эти операции, а не операции предыдущих
            // инструкций блока.
            //
            // ANA-7: длину даёт сам лифтер — он уже декодировал инструкцию;
            // второй раз декодируем только на отказе, где длины от него нет
            // (у нерасшифруемых байтов она 1, как у `decode_insn`).
            let before = ir.len();
            let len = match lifter.lift_bytes(&bytes, at, &mut ir) {
                Ok(len) => len,
                Err(error) => {
                    ir.truncate(before);
                    refused.push(Refusal { block: id, addr: at, error });
                    dis.decode_insn(&bytes, at).len
                }
            };

            let next = at.saturating_add(u64::from(len));
            if next <= at {
                break;
            }
            at = next;
        }
        ir.add_block(id, block.start, block.end, first..ir.len());
        ir.blocks_mut().last_mut().expect("add_block just pushed").succs =
            block.succs.iter().copied().collect();
    }

    LiftedFunc { ir, refused, entry, end, bits: u32::from(lifter.pointer_size()) * 8 }
}
