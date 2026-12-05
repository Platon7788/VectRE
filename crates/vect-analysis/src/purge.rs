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
    match own_rets(func) {
        OwnRets::Purge(n) => StackEffect::Purge(n),
        OwnRets::Reshapes => StackEffect::Reshapes,
        _ => StackEffect::Unknown,
    }
}

/// Снятие аргументов функции — [`StackEffect::Purge`], иначе `None`.
pub fn stack_purge(func: &LiftedFunc) -> Option<u32> {
    match stack_effect(func) {
        StackEffect::Purge(p) => Some(p),
        _ => None,
    }
}

/// Что говорят свои `Return` функции — звено цепочки [`inherit_effect`].
/// Разногласие и «не прочесть» — разные ответы: первое — свидетельство, что
/// у функции нет одного снятия (прототипа), второе — только нехватка
/// сведений.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OwnRets {
    /// `Return` нет вовсе (все выходы — хвосты или невозврат).
    Absent,
    /// Все `Return` прочитаны и согласны: `ret imm`.
    Purge(u32),
    /// Два прочитанных `Return` снимают разное (`ret 4` и `ret 8`).
    Disagree,
    /// Прочитанные согласны, но шаг SP какого-то `Return` не константа той
    /// же инструкции.
    Unreadable,
    /// Функция пишет SP из памяти ([`StackEffect::Reshapes`]).
    Reshapes,
    /// An opaque caller-frame transition disqualifies a conventional purge.
    OpaqueFrame,
}

/// Выходы функции по её собственному телу и её хвостовые переходы — звено
/// цепочки, по которой снятие наследуется ([`inherit_effect`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OwnExits {
    /// Свои `Return` ([`OwnRets`]).
    pub rets: OwnRets,
    /// Константные цели прямых переходов наружу, по возрастанию, — только
    /// те, у которых хоть один переход стоит с SP входа, доказанно
    /// (`purge_infer::balanced_tails`): `push x; jmp g` снимает со
    /// стека вызывающего на 4 меньше, чем `g`, и свидетелем снятия не
    /// служит.
    pub tails: Vec<u64>,
}

/// [`OwnExits`] функции по её Low: `block_start` — начала блоков её CFG
/// (переход на адрес, который блок не начинает, уходит из функции).
pub fn own_exits(func: &LiftedFunc, block_start: &dyn Fn(u64) -> bool) -> OwnExits {
    let mut tails: Vec<u64> = func
        .ir
        .ops()
        .filter(|(_, op)| matches!(op.code, OpCode::Branch | OpCode::CBranch))
        .filter_map(|(_, op)| op.inputs.first().filter(|t| t.space == Space::Const))
        .map(|t| t.offset)
        .filter(|&t| !block_start(t))
        .collect();
    tails.sort_unstable();
    tails.dedup();
    if !tails.is_empty() {
        let leaving = |t: u64| tails.binary_search(&t).is_ok();
        let mut balanced = crate::purge_infer::balanced_tails(func, &leaving);
        balanced.sort_unstable();
        balanced.dedup();
        tails = balanced;
    }
    OwnExits { rets: own_rets(func), tails }
}

/// [`OwnRets`] функции по её Low.
fn own_rets(func: &LiftedFunc) -> OwnRets {
    if crate::frame_calls::has_opaque_frame(func) {
        return OwnRets::OpaqueFrame;
    }
    if writes_sp_from_memory(func) {
        return OwnRets::Reshapes;
    }
    if func.ir.ops().any(|(id, op)| {
        matches!(op.code, OpCode::Call | OpCode::CallInd)
            && crate::frame_calls::is_frame_call(&func.ir, id)
    }) && !crate::purge_infer::modeled_returns_balance(func)
    {
        return OwnRets::OpaqueFrame;
    }
    let (mut any, mut unreadable, mut purge) = (false, false, None);
    for (id, op) in func.ir.ops() {
        if op.code != OpCode::Return {
            continue;
        }
        any = true;
        match ret_purge(func, id) {
            Some(this) => match purge {
                Some(p) if p != this => return OwnRets::Disagree,
                _ => purge = Some(this),
            },
            None => unreadable = true,
        }
    }
    match (any, unreadable, purge) {
        (false, _, _) => OwnRets::Absent,
        (true, false, Some(p)) => OwnRets::Purge(p),
        _ => OwnRets::Unreadable,
    }
}

/// Сколько функций цепочки хвостов [`inherit_effect`] смотрит, не больше.
pub const TAIL_CHAIN_MAX: usize = 64;

/// Снятие функции `root` с учётом хвостовых переходов: `jmp g` вместо
/// `call g; ret` снимает со стека вызывающего столько же, сколько `g`, —
/// цепочки `f → g → h` проходятся рабочим списком, петли (`f → g → f`)
/// гасит множество пройденных, длина — не больше [`TAIL_CHAIN_MAX`].
///
/// `exits(g)` — [`OwnExits`] функции `g`, `None` — `g` не функция (её
/// выход не свидетель). Свой [`OwnRets::Reshapes`] корня —
/// [`StackEffect::Reshapes`], как прежде. Иначе свидетели — `ret N` корня и
/// всех функций, достижимых сбалансированными хвостами (у прототипа одно
/// снятие, и любой выход его называет); [`OwnRets::Unreadable`] —
/// не свидетель (сведений нет). Разногласие — между звеньями или внутри
/// одного ([`OwnRets::Disagree`]), — `Reshapes` звена цепочки, ни одного
/// свидетеля или цепочка за пределом — [`StackEffect::Unknown`].
pub fn inherit_effect(root: u64, exits: &dyn Fn(u64) -> Option<OwnExits>) -> StackEffect {
    let Some(own) = exits(root) else { return StackEffect::Unknown };
    let mut purge = match own.rets {
        OwnRets::Reshapes => return StackEffect::Reshapes,
        OwnRets::Disagree | OwnRets::OpaqueFrame => return StackEffect::Unknown,
        OwnRets::Purge(p) => Some(p),
        OwnRets::Absent | OwnRets::Unreadable => None,
    };
    let mut seen: Vec<u64> = vec![root];
    let mut work: Vec<u64> = own.tails;
    while let Some(g) = work.pop() {
        if seen.contains(&g) {
            continue;
        }
        if seen.len() >= TAIL_CHAIN_MAX {
            return StackEffect::Unknown;
        }
        seen.push(g);
        let Some(next) = exits(g) else { continue };
        match next.rets {
            OwnRets::Purge(p) => match purge {
                Some(q) if q != p => return StackEffect::Unknown,
                _ => purge = Some(p),
            },
            OwnRets::Disagree | OwnRets::Reshapes | OwnRets::OpaqueFrame => {
                return StackEffect::Unknown;
            }
            OwnRets::Absent | OwnRets::Unreadable => {}
        }
        work.extend(next.tails);
    }
    purge.map_or(StackEffect::Unknown, StackEffect::Purge)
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
                // This Load belongs to a projected helper effect, not to the
                // caller's own prolog. Its exits still need actual proof.
                return !func.ir.ops_of_insn(id).any(|(cid, call)| {
                    matches!(call.code, OpCode::Call | OpCode::CallInd)
                        && crate::frame_calls::is_frame_call(&func.ir, cid)
                });
            }
            loaded.retain(|v| *v != out);
            if from_memory {
                loaded.push(out);
            }
        }
        false
    })
}

/// `imm` одного `Return` (операция `id`): шаг SP — константа `IntAdd` той
/// же инструкции минус ширина адреса возврата; `None` — не прочесть.
fn ret_purge(func: &LiftedFunc, id: vect_ir::OpId) -> Option<u32> {
    let sp = clobber::stack_pointer(func.bits);
    let ptr = u64::from(clobber::pointer_size(func.bits));
    let step = func
        .ir
        .ops_of_insn(id)
        .find(|(_, o)| o.code == OpCode::IntAdd && o.output == Some(sp))
        .and_then(|(_, o)| o.inputs.get(1))
        .filter(|c| c.space == Space::Const)
        .map(|c| c.offset)?;
    u32::try_from(step.checked_sub(ptr)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    type Table<'a> = &'a [(u64, OwnRets, &'a [u64])];

    fn exits_of<'a>(table: Table<'a>) -> impl Fn(u64) -> Option<OwnExits> + 'a {
        move |at| {
            table
                .iter()
                .find(|e| e.0 == at)
                .map(|&(_, rets, tails)| OwnExits { rets, tails: tails.to_vec() })
        }
    }

    /// `f → g → h`: `h` снимает 8 — и `f`, и `g` тоже.
    #[test]
    fn a_purge_is_inherited_through_a_tail_chain() {
        let t: Table<'_> =
            &[(1, OwnRets::Absent, &[2]), (2, OwnRets::Absent, &[3]), (3, OwnRets::Purge(8), &[])];
        let exits = exits_of(t);
        assert_eq!(inherit_effect(1, &exits), StackEffect::Purge(8));
        assert_eq!(inherit_effect(2, &exits), StackEffect::Purge(8));
    }

    /// Петля хвостов без единого `ret` — свидетелей нет; петля с `ret 4`
    /// у одного звена — 4 у каждого; обход кончается.
    #[test]
    fn a_tail_cycle_terminates() {
        let bare: Table<'_> = &[(1, OwnRets::Absent, &[2]), (2, OwnRets::Absent, &[1])];
        assert_eq!(inherit_effect(1, &exits_of(bare)), StackEffect::Unknown);
        let with_ret: Table<'_> = &[(1, OwnRets::Absent, &[2]), (2, OwnRets::Purge(4), &[1])];
        assert_eq!(inherit_effect(1, &exits_of(with_ret)), StackEffect::Purge(4));
        assert_eq!(inherit_effect(2, &exits_of(with_ret)), StackEffect::Purge(4));
    }

    /// Свой `ret 8` и хвост в функцию с `ret 4` — разногласие; хвост в
    /// функцию, чьё снятие не прочесть, или в не-функцию — не свидетель.
    #[test]
    fn disagreeing_exits_are_unknown_and_unreadable_ones_do_not_count() {
        let t: Table<'_> = &[
            (1, OwnRets::Purge(8), &[2]),
            (2, OwnRets::Purge(4), &[]),
            (3, OwnRets::Purge(8), &[4, 99]),
            (4, OwnRets::Unreadable, &[]),
            (5, OwnRets::Reshapes, &[2]),
            (6, OwnRets::Unreadable, &[2]),
        ];
        let exits = exits_of(t);
        assert_eq!(inherit_effect(1, &exits), StackEffect::Unknown);
        assert_eq!(inherit_effect(3, &exits), StackEffect::Purge(8));
        assert_eq!(inherit_effect(5, &exits), StackEffect::Reshapes);
        assert_eq!(inherit_effect(6, &exits), StackEffect::Purge(4));
        assert_eq!(inherit_effect(99, &exits), StackEffect::Unknown);
    }

    /// Разногласие своих `ret` (`ret 4` на одном пути, `ret 8` на другом) —
    /// у функции нет одного снятия: хвост в функцию с `ret 4` его не
    /// перекрывает, ни у корня, ни у звена цепочки. `Reshapes` звена — тоже
    /// не снятие.
    #[test]
    fn an_own_disagreement_is_not_overridden_by_a_tail() {
        let t: Table<'_> = &[
            (1, OwnRets::Disagree, &[2]),
            (2, OwnRets::Purge(4), &[]),
            (3, OwnRets::Absent, &[4]),
            (4, OwnRets::Disagree, &[2]),
            (5, OwnRets::Purge(4), &[6]),
            (6, OwnRets::Reshapes, &[]),
        ];
        let exits = exits_of(t);
        assert_eq!(inherit_effect(1, &exits), StackEffect::Unknown);
        assert_eq!(inherit_effect(3, &exits), StackEffect::Unknown);
        assert_eq!(inherit_effect(5, &exits), StackEffect::Unknown);
    }

    /// Цепочка длиннее [`TAIL_CHAIN_MAX`] — не прослежена.
    #[test]
    fn an_overlong_chain_is_unknown() {
        let n = TAIL_CHAIN_MAX as u64 + 4;
        let exits = move |at: u64| {
            (at <= n).then(|| OwnExits {
                rets: if at == n { OwnRets::Purge(4) } else { OwnRets::Absent },
                tails: if at < n { vec![at + 1] } else { Vec::new() },
            })
        };
        assert_eq!(inherit_effect(1, &exits), StackEffect::Unknown);
        assert_eq!(inherit_effect(n - 3, &exits), StackEffect::Purge(4));
    }
}
