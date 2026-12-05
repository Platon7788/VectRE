//! What the callers say about a return, against the function's own
//! evidence ([`decide`]): the last step of `exit_paths::infer_return`.

use super::*;

/// The function's own evidence about its return, gathered over the exits
/// by `exit_paths::infer_return`.
#[derive(Clone, Copy, Debug)]
pub(super) struct OwnReturn {
    /// The integer's width so far: the widest leaf, guesses and zeros
    /// folded in, `edx:eax` widened — `None` without an integer leaf.
    pub(super) int: Option<u16>,
    /// The float's width so far.
    pub(super) float: Option<u16>,
    /// The widths of leaves known for sure, zeros and guesses aside.
    pub(super) sure: Option<u16>,
    /// The widest width only guessed ([`super::exit_values::IntLeaves::guess`]).
    pub(super) int_guess: Option<u16>,
    /// Some leaf at the exits is a strong own integer.
    pub(super) strong_somewhere: bool,
    /// Every leaf at the exits is an integer (a strong own one or an integer
    /// callee's result handed on).
    pub(super) int_everywhere: bool,
    /// Some exit carries a grounded `void` callee's clobber.
    pub(super) void_leaf: bool,
    /// Every leaf is positive evidence of a byte
    /// ([`super::exit_values::IntLeaves::fits`]), none known wider
    /// ([`super::exit_values::IntLeaves::unfit`]): the own evidence is a
    /// byte return, which the callers reading only the low byte confirm.
    pub(super) byte_fit: bool,
    /// x86: the function keeps `edx` ([`super::kept_edx::EdxAtExits::kept`]):
    /// a caller reading it after the call reads its own value, kept across
    /// the call.
    pub(super) hi_kept: bool,
    /// x86: every exit may leave the caller's own `edx`
    /// ([`super::kept_edx::EdxAtExits::unsure`]): a caller reading `edx`
    /// proves no width either way.
    pub(super) hi_unsure: bool,
    /// The float's width is one only a tail target's `Hypothesis` gave.
    pub(super) float_guessed: bool,
    /// Every exit leaves an own floating-point value.
    pub(super) float_everywhere: bool,
}

/// The return the callers and the own evidence (`own`) decide together,
/// and on x64 the readers it takes as evidence of the width
/// ([`ProofRole::ReaderWidth`], [`ProofRole::ReaderFull`]).
pub(super) fn decide(
    abi: &Abi,
    callers: &[CallerSite],
    hints: &ReturnHints,
    own: OwnReturn,
) -> (Option<Return>, Vec<RetFact>) {
    let OwnReturn {
        mut int,
        mut float,
        sure,
        int_guess,
        strong_somewhere,
        int_everywhere,
        void_leaf,
        byte_fit,
        hi_kept,
        hi_unsure,
        float_guessed,
        float_everywhere,
    } = own;
    let demand = hints.demand;
    // x86 `edx:eax`: вызывающие сильнее своих признаков и тут. Компилятор
    // не читает после вызова испорченный регистр — читающий `edx` видел
    // старшую половину возврата. Вызывающие есть, и ни один `edx` не читает
    // и не отдаёт дальше в свой выход — возврат слово, а `edx` у выхода —
    // остаток вычисления (`mov edx, [ecx+8]` по дороге). "Ни один" needs
    // every call known ([`ReturnHints::callers_complete`]), as the byte rule
    // below: the visible callers of a vtable slot or a callback ignoring
    // `edx` say nothing of the unseen ones that may read it. A function
    // keeping `edx` (`hi_kept`) returns no high half, whatever its callers
    // read of their own `edx`. Where it may leave the caller's own `edx`
    // at every exit (`hi_unsure`: `mov eax, ecx; ret` is a fastcall
    // `make64(lo, hi)` passing `hi` through as well as an `int` an `/LTCG`
    // caller keeps `edx` across), a reader of `edx` proves no width either
    // way: whatever the width, a guess (`hi_doubt`).
    let edx_readers = callers.iter().any(|c| c.ret_hi == HighHalf::Read);
    let hi_read = !hi_kept && edx_readers;
    let hi_doubt = hi_unsure && edx_readers;
    // The callers narrowing an own `edx:eax` (a product's upper word, a
    // constant, the high half of a double-word operation at every exit)
    // prove only that this image needs the low word: C truncates a 64-bit
    // result its caller knows fits (`hashint`'s `ui % ((sizenode(t)-1)|1)`
    // reads `eax` of `_aullrem`, which returns `edx:eax`) — the word, a
    // guess (`wide_narrowed`; was `Int:4 Confirmed`).
    let mut wide_narrowed = false;
    if abi.ret_hi.is_some() {
        if hi_read {
            int = Some(int.map_or(8, |w| w.max(8)));
        } else if hints.callers_complete
            && !callers.is_empty()
            && callers.iter().all(|c| c.ret_hi == HighHalf::Unused)
        {
            wide_narrowed = int.is_some_and(|w| w > abi.ptr);
            int = int.map(|w| w.min(abi.ptr));
        }
    }

    // x64: the width the reading callers take of `rax`. One reading beyond
    // the low dword ([`CallerSite::ret_full`]) saw all of `rax` written:
    // eight bytes, whatever the own evidence — a 32-bit write zero-extends
    // (`lu_mem traversetable(..)` ends in `lea eax, ..`; its caller does
    // `add rsi, rax`). Reading callers that all take the low dword alone
    // ([`CallerSite::ret_dword`]) confirm no eight bytes: an `int` computed
    // in 64-bit registers is left whole in `rax` (`lua_gettop`: `sub rax,
    // [rdx]; sar rax, 4; ret`), and `return cast_int(loadUnsigned(S))` hands
    // on a `size_t`'s `rax` — the own width alone decides, a guess
    // (`dword_only` below). A reader handing `rax` on whole (`mov r8, rax`
    // for a call: Win64 leaves a 32-bit argument's upper half undefined)
    // says nothing of eight bytes either: it is no `ret_full`.
    // The readers behind callers handing the result on count as well
    // ([`ReturnHints::read_width`]).
    let lo_readers = || callers.iter().filter(|c| c.ret_lo == HighHalf::Read);
    let full_read =
        abi.bits == 64 && (lo_readers().any(|c| c.ret_full) || hints.read_width == ReadWidth::Full);
    if full_read {
        int = Some(int.map_or(8, |w| w.max(8)));
    }
    // Behind a forwarder too: `-Od` `propagatemark`'s `return
    // traversetable(g, h);` of an `lu_mem` computed by `mov eax, ..` — its
    // readers add all of `rax` (was `Int:4 Confirmed`).
    let some_reader = lo_readers().next().is_some() || hints.read_width != ReadWidth::None;
    let dword_only = abi.bits == 64 && !full_read && some_reader;
    // x64: a reader no operation is seen to take a width of — the call's
    // `rax` copied into the next call's argument register (an SSA call
    // takes no register input), also handed to the caller's own exit
    // beside a dword read, a walk cut short or missing a caller's site —
    // is no evidence of four
    // bytes either: the hidden consumer may take all of `rax`. Without a
    // reader proven to read the low dword, and with every reader proven
    // so, no width is confirmed (`width_unproven`): `call G; mov rcx, rax;
    // call H` of a 32-bit `lea eax, ..` was `Int:4 Confirmed`.
    // A reader taking the low dword itself and handing `rax` to its own
    // exit (`int g() { int r = f(); if (r < 0) log(); return r; }`) proves
    // the dword only with the walk over its own callers
    // ([`ReturnHints::read_width`]) proving it too.
    let walked_dword = hints.read_width == ReadWidth::Dword;
    let dword_proven = |c: &CallerSite| c.ret_dword && (!c.ret_handed || walked_dword);
    let unseen = lo_readers().any(|c| !c.ret_full && !dword_proven(c))
        || hints.read_width == ReadWidth::Unproven;
    let dword_seen = lo_readers().any(|c| c.ret_dword) || walked_dword;
    let width_unproven = abi.bits == 64 && !full_read && (unseen || !dword_seen);
    let mut readers: Vec<RetFact> = Vec::new();
    if abi.bits == 64 {
        for c in lo_readers() {
            readers.push(if c.ret_full {
                RetFact::own(c.at, ProofRole::ReaderFull, true)
            } else {
                RetFact::own(c.at, ProofRole::ReaderWidth, dword_proven(c))
            });
        }
        match hints.read_width {
            ReadWidth::None => {}
            ReadWidth::Full => readers.push(RetFact::own(0, ProofRole::ReaderFull, true)),
            w => readers.push(RetFact::own(0, ProofRole::ReaderWidth, w == ReadWidth::Dword)),
        }
    }

    // Вызывающий, который читает результат, сильнее собственных признаков:
    // он видел, что значение кому-то нужно.
    // x86: a caller's `Float` is strict — it stores the callee's `ST0` and
    // never reads `eax` for its value ([`super::sites`]); another caller's
    // `Int` may be only a rebuilt `eax` slot, so `Float` wins.
    let x87_float = abi.bits == 32 && callers.iter().any(|c| c.ret_used == Some(ValueKind::Float));
    // The integer demand is resolved over the callers' graph ([`Demand`]):
    // a caller passing the result to its own exit counts as much as its own
    // result is needed.
    let int_read = demand == Demand::Read;
    // Every caller reading `eax` reads only its low byte
    // ([`CallerSite::ret_byte`]: `test al, al`, `movzx ecx, al`) and none
    // hands it on: MSVC reads a `bool` (`xor eax, eax; cmp; setne al`) so,
    // an `int` by `test eax, eax`. A forwarding caller's own width is not
    // known here, so it leaves the width to the own evidence. "Every" needs
    // every call known ([`ReturnHints::callers_complete`]): the one direct
    // caller of a virtual `int GetState()` testing `al` says nothing of the
    // vtable callers comparing `eax`.
    let byte_read = hints.callers_complete
        && !hi_read
        && callers.iter().any(|c| c.ret_lo == HighHalf::Read)
        && callers.iter().all(|c| match c.ret_lo {
            HighHalf::Read => c.ret_byte,
            HighHalf::Forwarded => false,
            HighHalf::Unused => true,
        });
    let from_callers = if x87_float {
        Some(ValueKind::Float)
    } else if hi_read || int_read {
        Some(ValueKind::Int)
    } else if callers.iter().any(|c| c.ret_used == Some(ValueKind::Float)) {
        Some(ValueKind::Float)
    } else {
        None
    };
    // Without a reading caller, own evidence decides, and only strong own
    // evidence stands against the callers' graph:
    // - nobody needs the integer (`Unused`): it is erased unless some leaf
    //   at the exits is a strong own integer — a value computed for the
    //   exit, read by nothing in the function (`return fs->pc - 1` of
    //   `luaK_code`, inlined into every reader but one that drops it;
    //   `return old` of `lua_atpanic`) — and every leaf an integer, a strong
    //   one or an integer callee's result handed on unread (`luaK_codek`:
    //   `return luaK_codeABx(..)` beside `p` kept across `codeextraarg`), no
    //   tail into a `void` target among the exits. Kept, it stays a
    //   `Hypothesis`: in this image nobody reads it, the source declared it.
    //   A leftover the function reads (`lua_createtable`'s load beside
    //   `luaC_step`) is erased.
    // - nobody is known to (`Unknown`) and some exit carries a grounded
    //   `void` callee's clobber: an integer function cannot return a
    //   clobber on any path, so own operations the function also reads are
    //   scratch at the other exits. A strong own integer at some exit
    //   outweighs it.
    let erase = match demand {
        Demand::Unused => !(strong_somewhere && int_everywhere),
        Demand::Unknown => void_leaf && !strong_somewhere,
        Demand::Read => false,
    };
    if from_callers.is_none() && erase {
        int = None;
    }
    // x64 `xmm0` without a reading caller while nobody needs a float
    // (`hints.float_demand`, the walk over `xmm0`: every caller known, none
    // reads it, passes it into a call or hands it to an exit where it is
    // needed): an own `xmm0` value is scratch — an indirect call's clobber
    // (`luaM_free_` through `frealloc`), a copy. Not by `demand`, the
    // integer's: a caller forwarding `xmm0` (`double wrap(double x) {
    // return half(x); }`) or passing it straight into the next call
    // (`use(half(x))`: `xmm0` is also the first float argument on Win64, and
    // an SSA call takes no register input) reads no `rax`.
    if abi.bits == 64 && from_callers.is_none() && hints.float_demand == Demand::Unused {
        float = None;
    }
    // The byte read narrows only own evidence that is a byte at every leaf
    // (`byte_fit`): a byte written or zero-extended (`xor eax, eax; setne
    // al`, `movzx eax, byte [m]`), a zero, a callee whose own value fits one.
    // A caller masking an `int` reads a byte too (`if (f() & 4)` is `test
    // al, 4`, `(char)f()` stored by `mov [m], al`, a pointer's tag bit), so
    // a wider own value (`mov eax, [ecx+8]; ret`) keeps its width — and so
    // does a value nobody knows the width of (an indirect call's result, a
    // guess, a call not proven to keep `eax`): merely reading its low byte
    // proves no byte return.
    let narrowed = byte_read && byte_fit && from_callers == Some(ValueKind::Int);
    if narrowed {
        int = Some(1);
    }
    // The width rests on a guess ([`IntLeaves::guess`]) where the widest
    // guessed width is the width and exceeds every leaf known for sure: a
    // guessed callee leaf beside an own leaf of the same width decides
    // nothing. A width the byte-reading callers decided rests on them, and
    // so does one a caller reading all of `rax` decided (`full_read`).
    let width_guessed = !narrowed
        && !full_read
        && int_guess.is_some_and(|g| int == Some(g) && sure.is_none_or(|s| g > s));
    let width = |kind: ValueKind| match kind {
        ValueKind::Int => int.unwrap_or(abi.ptr),
        ValueKind::Float => float.unwrap_or(8),
    };
    let ret = match (from_callers, int, float) {
        (Some(kind), _, _) => {
            let size = width(kind);
            // A wide x86 return is confirmed only by a caller that reads EDX;
            // a changed EDX alone is own-code evidence, and consuming EAX
            // cannot promote that guessed width to confirmed. Nor a width
            // that rests on a guess ([`IntLeaves::guess`]: `return g(..)` of
            // a `Hypothesis` `Int:4`, a call not proven to keep `eax`).
            let wide_guess = abi.bits == 32 && size > abi.ptr && !hi_read;
            // x64: eight bytes only the callers reading the low dword met.
            let dword_guess = dword_only && size > 4;
            let guess = wide_guess
                || width_guessed
                || dword_guess
                || width_unproven
                || hi_doubt
                || wide_narrowed;
            let unproven = match kind {
                ValueKind::Int => guess,
                ValueKind::Float => float_guessed,
            };
            let confidence = if unproven { Confidence::Hypothesis } else { Confidence::Confirmed };
            Some(Return { kind, size, confidence })
        }
        // x86: the x87 stack is empty at a return without a result. An own
        // value there is one; `eax` is what a callee left in it.
        (None, Some(_), Some(size)) if abi.bits == 32 && float_everywhere => {
            Some(Return { kind: ValueKind::Float, size, confidence: Confidence::Hypothesis })
        }
        (None, Some(size), _) => {
            Some(Return { kind: ValueKind::Int, size, confidence: Confidence::Hypothesis })
        }
        (None, None, Some(size)) => {
            Some(Return { kind: ValueKind::Float, size, confidence: Confidence::Hypothesis })
        }
        (None, None, None) => None,
    };
    (ret, readers)
}
