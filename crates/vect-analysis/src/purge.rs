//! Сколько байт аргументов снимает функция сама — `ret imm` по её Low
//! (B1, задача 3b).
//!
//! Лифтер раскладывает `ret imm` в `t = Copy sp; target = Load t; sp = sp +
//! step; Return(target)` с `step = ширина указателя + imm` (см.
//! `vect-lift`, `control.rs`): шаг у декодера уже содержит и адрес
//! возврата, и аргументы. Здесь он читается обратно — из константы того
//! `IntAdd`, что пишет SP той же инструкцией, что и `Return`. Это единственное
//! место, где по телу вызываемого можно узнать, на сколько сдвинется стек
//! вызывающего после `call`: у stdcall и у CRT-хелперов вроде `_allmul` это
//! не ширина указателя, и без этого числа всё, что вызывающий читает из
//! кадра после вызова, читается с ошибкой в `imm` байт.
//!
//! Low, а не байты и декодер: Low уже есть у каждой функции (`vir_low`), и
//! запрос над ним не читает страницы заново; константа лежит на той же
//! инструкции, что и `Return`, — искать по адресу, а не по соседству в
//! арене, так что порядок операций внутри инструкции не важен.

use vect_ir::{OpCode, Space};
use vect_vir_interp::clobber;

use crate::LiftedFunc;

/// Как функция обходится со стеком вызывающего.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StackEffect {
    /// Обычная функция: `ret imm` снимает `imm` байт аргументов (0 у
    /// простого `ret`).
    Purge(u32),
    /// Снятие не прочесть: `Return` нет, шаг SP не константа или `ret`
    /// расходятся.
    Unknown,
    /// Функция пишет SP значением, прочитанным из памяти (`sub esp,
    /// [esp+0Ch]` у `__EH_prolog3`, `__SEH_prolog4`): строит кадр
    /// *вызывающего* и возвращается с другим SP. Её `ret` — не снятие
    /// аргументов, и SP вызывающего после вызова из тела не выводится.
    Reshapes,
}

/// [`StackEffect`] функции по её Low.
pub fn stack_effect(func: &LiftedFunc) -> StackEffect {
    if writes_sp_from_memory(func) {
        return StackEffect::Reshapes;
    }
    stack_purge_of_rets(func).map_or(StackEffect::Unknown, StackEffect::Purge)
}

/// Снятие аргументов функции — [`StackEffect::Purge`], иначе `None`.
pub fn stack_purge(func: &LiftedFunc) -> Option<u32> {
    match stack_effect(func) {
        StackEffect::Purge(p) => Some(p),
        _ => None,
    }
}

/// Какая-то инструкция пишет SP значением, загруженным из памяти ею же
/// (`sub esp, [m]`, `mov esp, [m]`, `pop esp`). `pop reg` — нет: SP там
/// двигает константа.
fn writes_sp_from_memory(func: &LiftedFunc) -> bool {
    let sp = clobber::stack_pointer(func.bits);
    let mut insn_at = None;
    // Слоты, чьё текущее значение в этой инструкции загружено из памяти
    // (или посчитано из загруженного). По порядку операций: `leave` пишет
    // `esp = ebp` раньше, чем `ebp` из памяти, — это не запись SP из памяти.
    let mut loaded: Vec<vect_ir::Varnode> = Vec::new();
    func.ir.ops().any(|(id, op)| {
        let at = func.ir.addr_of(id);
        if insn_at != Some(at) {
            insn_at = Some(at);
            loaded.clear();
        }
        let from_memory = op.code == OpCode::Load || op.inputs.iter().any(|i| loaded.contains(i));
        if let Some(out) = op.output {
            if from_memory && out == sp {
                return true;
            }
            loaded.retain(|v| *v != out);
            if from_memory {
                loaded.push(out);
            }
        }
        false
    })
}

/// `ret imm` функции по её Low: `imm`, если все `Return` согласны;
/// `Some(0)` у простого `ret`; `None` — в функции нет `Return`, или у
/// какого-то из них шаг SP не константа той же инструкции, или они
/// расходятся (`ret 8` на одном пути, `ret 16` на другом — прототипа у
/// такой функции нет).
fn stack_purge_of_rets(func: &LiftedFunc) -> Option<u32> {
    let sp = clobber::stack_pointer(func.bits);
    let ptr = u64::from(clobber::pointer_size(func.bits));
    let mut purge: Option<u32> = None;
    for (id, op) in func.ir.ops() {
        if op.code != OpCode::Return {
            continue;
        }
        let step = func
            .ir
            .ops_of_insn(id)
            .find(|(_, o)| o.code == OpCode::IntAdd && o.output == Some(sp))
            .and_then(|(_, o)| o.inputs.get(1))
            .filter(|c| c.space == Space::Const)
            .map(|c| c.offset)?;
        let this = u32::try_from(step.checked_sub(ptr)?).ok()?;
        match purge {
            Some(p) if p != this => return None,
            _ => purge = Some(this),
        }
    }
    purge
}
