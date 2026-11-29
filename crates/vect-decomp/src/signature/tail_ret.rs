//! What a tail exit says of the return ([`tail_callee_ret`]), and when a
//! callee's or tail target's width is only a guess ([`guessed_width`]) —
//! for the return inference of [`super::exit_paths`].

use super::*;

/// Whether an integer callee's result `r`, by a call or a tail, gives this
/// function only a guessed width ([`super::exit_values::IntLeaves::guess`]):
/// any width the callee did not confirm. A callee's `Hypothesis` is no proof
/// of anything ([`super::proof`]): its width may be a guess itself
/// ([`Signature::ret_width_guessed`]: an indirect call's full register
/// forwarded), the same doubt of `edx` one level down (an `edx:eax` only an
/// `/LTCG` caller's own `edx` read), a dword only readers of the low dword
/// met, or the fixpoint's own computation (a guess handed round the cycle
/// confirms nothing: an indirect base case's full register came back
/// `Confirmed`).
pub(super) fn guessed_width(r: Return) -> bool {
    r.confidence != Confidence::Confirmed
}

/// Что хвостовой выход говорит о возврате ([`tail_callee_ret`]).
pub(super) enum TailRet {
    /// Цель не возвращается: выход не возврат и о нём не говорит.
    Never,
    /// Возврат цели (`None` — цель ничего не возвращает), то, укладываются
    /// ли её собственные признаки в байт ([`Signature::ret_byte_fit`]), и
    /// угадана ли её ширина ([`Signature::ret_width_guessed`]).
    Returns(Option<Return>, bool, bool),
}

/// Выход `(block, index)` — хвостовой переход с SP входа (`balanced` —
/// адреса таких, по возрастанию) в функцию с известной сигнатурой: её
/// возврат. `return g(..)` возвращает ровно то, что `g`; `eax` у перехода —
/// значение до `g`, которое `g` затрёт или (`void`) оставит мусором, — не
/// свидетельство ни о чём. The target's result is mirrored whatever its
/// confidence (`lua_getfield` → `auxgetstr` `Int:4`, `arith_add` → `arith`
/// `Int:4` instead of `Int:8` from the leftover in `rax`): mirroring only a
/// guessed `void` and falling back to `eax` at the jump otherwise lost more
/// right results on lua (`arith_*`, `iter_aux*`) than it fixed (`f_call` →
/// `luaD_callnoyield`, whose wrong `Int` is `ccall`'s); a width it did not
/// confirm is a guess ([`guessed_width`]). Со смещённым SP цель
/// возвращается не в вызывающего этой функции так, как вернулась бы эта.
/// `None` — не такой выход или сигнатура цели — незнание
/// (`Confidence::Unknown`): решает вывод по `eax` у перехода.
pub(super) fn tail_callee_ret(
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    balanced: &[u64],
    block: usize,
    index: usize,
) -> Option<TailRet> {
    let op = ssa.blocks.get(block)?.ops.get(index)?;
    if !matches!(op.code, OpCode::Branch | OpCode::CBranch)
        || balanced.binary_search(&op.addr).is_err()
    {
        return None;
    }
    let &(_, sig) = callees.iter().find(|&&(at, _)| at == op.addr)?;
    if sig.noreturn {
        return Some(TailRet::Never);
    }
    if sig.confidence == Confidence::Unknown {
        return None;
    }
    Some(TailRet::Returns(sig.ret, sig.ret_byte_fit, sig.ret_width_guessed))
}
