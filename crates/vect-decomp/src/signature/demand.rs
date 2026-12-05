//! Спрос на целый возврат функции (x86 и x64) и то, что база знает о возврате
//! сверх SSA и точек вызова.

use super::{CallerSite, HighHalf};

/// Нужен ли кому-нибудь целый возврат функции — по точкам вызова
/// ([`CallerSite::ret_lo`]), без сигнатур вызывающих. `Unused < Unknown <
/// Read`.
///
/// Свидетельство сверху: компилятор не читает после вызова испорченный
/// регистр, поэтому вызывающий, читающий `eax`, видел результат. Отдающий
/// результат дальше в свой выход (`return f(x)`, хвостовой `jmp f`) нужен
/// ровно настолько, насколько нужен его собственный — это решает база по
/// графу вызывающих (`vect-db`, `ret_demand`); здесь —
/// [`Demand::from_sites`] по одним точкам. Тот же обход по `xmm0`
/// ([`CallerSite::ret_xmm`]) — спрос на вещественный возврат x64
/// ([`ReturnHints::float_demand`]): спрос на `rax` о `xmm0` не говорит.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Demand {
    /// Вызывающие известны все, и ни один результат не читает и не отдаёт
    /// туда, где его читают: функция `void`.
    Unused,
    /// Не известно: вызывающих не видно (вход образа, экспорт, адрес
    /// функции взят), или результат уходит туда, о чём не знаем. Решают
    /// собственные признаки функции.
    #[default]
    Unknown,
    /// Хоть один вызывающий читает результат (сам или через свой выход).
    Read,
}

/// x64: what the callers reading a return take of `rax` — those reading the
/// call's `rax` themselves and those behind callers handing it on (`return
/// f(x)`, a tail onto the entry: the value reaching them is the callee's,
/// as wide). Found by the base over the callers' graph (`vect-db`,
/// `read_width`), as [`Demand`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReadWidth {
    /// No reader seen.
    #[default]
    None,
    /// Every reader seen takes the low dword alone
    /// ([`CallerSite::ret_dword`]).
    Dword,
    /// Some reader may take more than seen: one whose take no operation
    /// shows (neither [`CallerSite::ret_full`] nor
    /// [`CallerSite::ret_dword`]: the call's `rax` copied into the next
    /// call's argument register), or readers the walk did not see (cut
    /// short, past the caller cap, in an excluded region, behind a
    /// forwarder whose address is taken). No width is proven by the
    /// readers.
    Unproven,
    /// Some reader takes all of `rax` ([`CallerSite::ret_full`]).
    Full,
}

/// Что база знает о возврате функции сверх её SSA и точек вызова —
/// [`infer_signature_with`](super::infer_signature_with).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReturnHints {
    /// Спрос по графу вызывающих ([`Demand`]).
    pub demand: Demand,
    /// x64: the same walk over `xmm0` ([`CallerSite::ret_xmm`]) — whether
    /// anyone needs a float return. `demand` is the integer's (`rax`) and
    /// says nothing of `xmm0`: only this one being `Unused` lets an own
    /// `xmm0` value at the exits be scratch.
    pub float_demand: Demand,
    /// x64: what the readers behind the callers take of `rax`
    /// ([`ReadWidth`]), beside the call sites given.
    pub read_width: ReadWidth,
    /// Адреса вызовов этой функции, чей вызываемый доказанно сохраняет
    /// `eax` (сводка, CS-3: `__security_check_cookie` эпилога /GS). SSA
    /// сигнатуры портит вызов по ABI; у выхода за таким вызовом `eax` —
    /// значение до него. По возрастанию.
    pub kept: Vec<u64>,
    /// Calls among the same candidates whose keeping `eax`/`rax` nobody
    /// could prove either way (the callee unknown to the summary, its
    /// summary incomplete): the value at an exit behind one may be the
    /// value before it, so its callee's `void` is no evidence that the
    /// function returns nothing. By address, ascending.
    pub unproven: Vec<u64>,
    /// Calls whose callee's `void` is grounded, not inferred: an import
    /// declared `void` (`free`, `clearerr`). Only such a call's clobber at an
    /// exit is evidence that this function returns nothing; a callee `void`
    /// only by its own inference — found functions included, whatever their
    /// callers' [`Demand`] — is evidence neither way. An import tail
    /// (`jmp [__imp_free]`) by the jump's address. By address, ascending.
    pub void_grounded: Vec<u64>,
    /// The call sites given are every call of the function: its address is
    /// not taken (no pointer in code or data, no export, no entry point or
    /// seed), nobody jumps onto its entry, it has known callers, no more
    /// than the base reads, none in an excluded region and each with a
    /// site. Only then can "every caller reads only the low byte"
    /// ([`CallerSite::ret_byte`]) narrow the return: an unseen caller (a
    /// vtable slot, an export's user) may read the whole register.
    pub callers_complete: bool,
    /// Calls and tails into this function's own call-graph component under
    /// the fixed point (a self call included), whose callee's signature is
    /// the iteration's own: at a cycle head's first iteration it is
    /// `Signature::bottom`, the start of the iteration and no knowledge of
    /// the callee. Such a leaf still at the bottom (`Confidence::Unknown`,
    /// or a member computed against the bottom alone:
    /// [`Signature::ret_pending`](super::Signature::ret_pending)) is no
    /// evidence of a width and neither proves nor disproves a byte return
    /// ([`Signature::ret_byte_fit`](super::Signature::ret_byte_fit)), so a
    /// recursive function handing on its own result settles on the width and
    /// the byte of its other leaves — whichever member is the cycle head.
    /// Listed by the call graph, the same at every iteration
    /// ([`in_fixpoint`]): a member whose answer is incomplete (a frame
    /// diagnostic, a call into an excluded region, a budget) is still
    /// computed by the fixpoint. Only a member the base knows nothing of for
    /// good (its SSA or frame refused: [`in_fixpoint`] false) stays a callee
    /// not known. By address, ascending.
    pub recursive: Vec<u64>,
    /// Calls through an import slot (`call [__imp_X]`) whose import is
    /// declared with a result (`_gmtime64`, `_time64`, `strlen`): the
    /// declaration's `Return`, as a found callee's confirmed one; an import
    /// tail (`jmp [__imp_memcmp]`) by the jump's address. A declaration is
    /// no signature of the fixed point. By address, ascending. A `void`
    /// declaration is in
    /// [`void_grounded`](Self::void_grounded).
    pub declared: Vec<(u64, super::Return)>,
    /// x86: the calls through an import slot (`call [__imp_X]`), each with
    /// the registers the import may take ([`ImportRegs`]). What an import
    /// hands back is only what it is handed (`edx_calls`); any other call
    /// without a signature — an indirect one, code not found as a function
    /// — may hand back anything. By address, ascending.
    pub imports: Vec<(u64, ImportRegs)>,
}

/// x86: the registers an import may take besides its stack arguments
/// ([`ReturnHints::imports`], module `edx_calls`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportRegs {
    /// `ecx`: unless its convention is known to take no register (a
    /// declared `__cdecl` or `__stdcall`) — `this` of a `__thiscall`, the
    /// first argument of a `__fastcall`, and anything of an import whose
    /// convention nobody knows (an undecorated name, an ordinal).
    pub ecx: bool,
    /// `edx`: unless the import is declared to return `edx:eax` (`__int64
    /// _time64(..)`) and takes no argument there — any other may leave it
    /// as it found it (`GetLastError` does not touch `edx`), handing the
    /// caller's `edx` back.
    pub edx: bool,
}

impl ImportRegs {
    /// Both: an import whose convention and result nobody knows.
    pub const ANY: ImportRegs = ImportRegs { ecx: true, edx: true };
}

/// Whether a callee of the function's own call-graph component, its current
/// answer `callee`, is computed by the fixed point
/// ([`ReturnHints::recursive`]): every member but one the base knows nothing
/// of for good — `Confidence::Unknown` in an incomplete answer, a refused
/// SSA or frame, or a budget spent before the confidence was set. The cycle
/// head's start (`Signature::bottom`, complete) is computed by it. Not by
/// `done`: a member's own diagnostic (a frame's, an excluded region's)
/// clears `done` at every iteration while its start does not, so the member
/// counted as recursive only while it sat at the head's bottom, and the
/// fixed point depended on the head again.
pub fn in_fixpoint(callee: &crate::Partial<super::Signature>) -> bool {
    callee.done || callee.value.confidence != super::Confidence::Unknown
}

impl Demand {
    /// Спрос по одним точкам вызова: читающий — `Read`; отдающий дальше или
    /// ни одного вызывающего — `Unknown` (чей выход и кому нужен, отсюда
    /// не видно); иначе `Unused`.
    pub fn from_sites(callers: &[CallerSite]) -> Demand {
        if callers.iter().any(|c| c.ret_lo == HighHalf::Read) {
            Demand::Read
        } else if callers.is_empty() || callers.iter().any(|c| c.ret_lo == HighHalf::Forwarded) {
            Demand::Unknown
        } else {
            Demand::Unused
        }
    }
}
