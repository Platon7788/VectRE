//! Вызовы, сдвигающие указатель стека на значение регистра (F30c).
//!
//! x86-проба alloca (`_alloca_probe`, `_chkstk` 32-битного CRT,
//! `_alloca_probe_8`/`_16`) не возвращает стек на место: по контракту rdex
//! (`crt_helpers`, роль `AllocaProbe`/`AllocaProbeAligned`) она опускает
//! указатель стека на `eax` и выравнивает его вниз. Компилятор, которому
//! нужен кадр больше страницы, ставит `mov eax, N; call _chkstk` **вместо**
//! `sub esp, N` — без этой модели кадр такой функции считался бы пустым, и
//! её локальные `[esp+x]` попадали бы на адрес возврата и аргументы.
//!
//! Модель — явные операции перед инструкцией вызова, по её адресу:
//! `esp = esp - eax` и, если есть выравнивание, `esp = esp & -align`. Сам
//! вызов дальше — как любой: адрес возврата кладётся и снимается (снятия
//! аргументов у пробы нет), и сдвиг остаётся за ним. Через Low перепись
//! видят построитель SSA и оба исполнителя оракула 2 одинаково.
//!
//! Какие цели — пробы, решает вызывающий: rdex их сертифицирует, а
//! эффект берётся только у сертифицированных (`Effect::usable_abi`).

use vect_ir::{FuncIr, ImageHashMap, Op, OpCode, Space, Varnode};

use crate::LiftedFunc;

/// Сдвиг стека вызовом: вниз на значение общего регистра `register` (номер
/// в кодировке x86), затем вниз до кратного `align`, если оно есть.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpShift {
    /// Номер общего регистра в кодировке x86 (`eax` — 0).
    pub register: u8,
    /// Выравнивание нового указателя стека (степень двойки), если есть.
    pub align: Option<u8>,
}

/// Цели вызовов со сдвигом стека: прямые (`call rel` — адрес тела или
/// переходника к нему) и ячейки импорта (`call [slot]`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallSpEffects {
    /// Адрес цели прямого вызова → сдвиг.
    pub direct: ImageHashMap<u64, SpShift>,
    /// Адрес ячейки импорта → сдвиг.
    pub slots: ImageHashMap<u64, SpShift>,
}

impl CallSpEffects {
    /// Нет ни одной цели.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.direct.is_empty() && self.slots.is_empty()
    }
}

/// Сдвиг, который делает вызов операцией `call` из `ops` одной инструкции:
/// `Call` с константной целью из `direct`, или `CallInd` через временную,
/// загруженную этой же инструкцией из константной ячейки из `slots`
/// (адрес — константа или `Copy` константы).
fn shift_of(ops: &[&Op], effects: &CallSpEffects) -> Option<SpShift> {
    for op in ops {
        match op.code {
            OpCode::Call => {
                let target = op.inputs.first().filter(|t| t.space == Space::Const)?;
                return effects.direct.get(&target.offset).copied();
            }
            OpCode::CallInd => {
                return effects.slots.get(&slot_of(ops, op)?).copied();
            }
            _ => {}
        }
    }
    None
}

/// Ячейка, через которую идёт `transfer` (`call [slot]`, `jmp [slot]`) —
/// последняя операция инструкции `ops`.
pub(crate) fn slot_of(ops: &[&Op], transfer: &Op) -> Option<u64> {
    let via = *transfer.inputs.first()?;
    let load = ops.iter().find(|o| o.code == OpCode::Load && o.output == Some(via))?;
    constant(ops, *load.inputs.first()?)
}

/// Значение варнода `vn` внутри инструкции `ops`: константа или временная,
/// записанная `Copy` константы (адрес `[disp32]` лифтер кладёт так).
fn constant(ops: &[&Op], vn: Varnode) -> Option<u64> {
    if vn.space == Space::Const {
        return Some(vn.offset);
    }
    ops.iter()
        .rev()
        .find(|o| o.output == Some(vn))
        .filter(|o| o.code == OpCode::Copy)
        .and_then(|o| o.inputs.first())
        .filter(|c| c.space == Space::Const)
        .map(|c| c.offset)
}

/// Операции сдвига `shift` под режимом `bits`.
fn shift_ops(shift: SpShift, bits: u32) -> Vec<Op> {
    let width = vect_vir_interp::clobber::pointer_size(bits);
    let sp = vect_vir_interp::clobber::stack_pointer(bits);
    let reg = Varnode::reg(u64::from(shift.register) * 8, width);
    let mut out = vec![Op::with_output(OpCode::IntSub, sp, &[sp, reg])];
    if let Some(align) = shift.align.filter(|a| a.is_power_of_two() && *a > 1) {
        let all = if width >= 8 { u64::MAX } else { (1u64 << (u32::from(width) * 8)) - 1 };
        let mask = all & !(u64::from(align) - 1);
        out.push(Op::with_output(OpCode::IntAnd, sp, &[sp, Varnode::constant(mask, width)]));
    }
    out
}

/// `low` с операциями сдвига перед каждой инструкцией вызова из `effects`
/// (модульный комментарий). Без таких вызовов — тот же `low`, без копии.
#[must_use]
pub fn apply_call_sp_effects(low: LiftedFunc, effects: &CallSpEffects) -> LiftedFunc {
    if effects.is_empty() {
        return low;
    }
    // Начала инструкций со сдвигом: индекс первой операции → сдвиг.
    let mut at: ImageHashMap<usize, SpShift> = ImageHashMap::default();
    let ops: Vec<(u64, &Op)> = low.ir.ops().map(|(id, op)| (low.ir.addr_of(id), op)).collect();
    let mut i = 0;
    while i < ops.len() {
        let addr = ops[i].0;
        let mut end = i + 1;
        while end < ops.len() && ops[end].0 == addr {
            end += 1;
        }
        let insn: Vec<&Op> = ops[i..end].iter().map(|(_, op)| *op).collect();
        if insn.iter().any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd))
            && let Some(shift) = shift_of(&insn, effects)
        {
            at.insert(i, shift);
        }
        i = end;
    }
    if at.is_empty() {
        return low;
    }
    let mut ir = FuncIr::new();
    for block in low.ir.blocks() {
        let first = ir.len();
        for k in block.ops.clone() {
            let (addr, op) = ops[k];
            if let Some(&shift) = at.get(&k) {
                for extra in shift_ops(shift, low.bits) {
                    ir.push(addr, extra);
                }
            }
            ir.push(addr, op.clone());
        }
        ir.add_block(block.id, block.start, block.end, first..ir.len());
        ir.blocks_mut().last_mut().expect("add_block just pushed").succs = block.succs.clone();
    }
    LiftedFunc { ir, ..low }
}
