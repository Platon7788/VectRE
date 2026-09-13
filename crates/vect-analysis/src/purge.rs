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

/// `ret imm` функции по её Low: `imm`, если все `Return` согласны;
/// `Some(0)` у простого `ret`; `None` — в функции нет `Return`, или у
/// какого-то из них шаг SP не константа той же инструкции, или они
/// расходятся (`ret 8` на одном пути, `ret 16` на другом — прототипа у
/// такой функции нет).
pub fn stack_purge(func: &LiftedFunc) -> Option<u32> {
    let sp = clobber::stack_pointer(func.bits);
    let ptr = u64::from(clobber::pointer_size(func.bits));
    let mut purge: Option<u32> = None;
    for (id, op) in func.ir.ops() {
        if op.code != OpCode::Return {
            continue;
        }
        let addr = func.ir.addr_of(id);
        let step = func
            .ir
            .ops_at(addr)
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
