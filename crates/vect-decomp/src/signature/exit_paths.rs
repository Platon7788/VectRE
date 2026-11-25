//! Выходы функции, тип возврата, сохранённые регистры и noreturn — для вывода сигнатуры.

use super::byte_fit::byte_fit;
use super::caller_return::OwnReturn;
use super::exit_values::{
    FloatLeaf, IntLeaves, as_value, block_value, hi_feeds, high_half_value, loaded,
    payload_unshared, stored_only, use_counts, widen, width_of, zero_written,
};
use super::*;

// ── Выходы, возврат, сохранённые регистры, noreturn ──────────────────────

pub(super) fn exits(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<Exits, Exhausted> {
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let mut returns = Vec::new();
    let mut tail_points = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            match op.code {
                OpCode::Return => returns.push((bi, oi)),
                OpCode::Branch | OpCode::CBranch if tails.contains(&op.addr) => {
                    tail_points.push((bi, oi));
                }
                _ => {}
            }
        }
    }
    // «Выход предположен» — только там, где выход правда есть, но не
    // `Return`: у функции без единого выхода (`noreturn`) предполагать
    // нечего, и ограничивать её уверенность не за что.
    let mut balanced_tails: Vec<u64> =
        frame.tails.iter().filter(|&&(_, sp)| sp == Rel::Known(0)).map(|&(at, _)| at).collect();
    balanced_tails.sort_unstable();
    Ok(match (returns.is_empty(), tail_points.is_empty()) {
        (true, false) => Exits { points: tail_points, assumed: true, balanced_tails },
        (true, true) => Exits { points: Vec::new(), assumed: false, balanced_tails },
        _ => Exits { points: returns, assumed: false, balanced_tails },
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn infer_return(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    exits: &Exits,
    callers: &[CallerSite],
    callees: &[(u64, &Signature)],
    hints: &ReturnHints,
) -> InferredReturn {
    let points = exits.points.as_slice();
    // A call or tail into this function's own component still at the
    // fixpoint's bottom ([`ReturnHints::recursive`]): the cycle head's
    // `Signature::bottom`, or a member whose every integer leaf is such a
    // call ([`Signature::ret_pending`]) — the bottom handed on. No evidence
    // of any kind ([`IntLeaves::bottom`]): counted against a byte, a
    // recursive function forwarding its own result never settled on one;
    // counted as a full register, it settled on that width. Read alike
    // whether the member was computed against the head's bottom or the head
    // itself is at it, the fixed point is the same whichever member Salsa
    // makes the cycle head.
    let recursive = |at: u64| hints.recursive.binary_search(&at).is_ok();
    let bottom = |at: u64| {
        recursive(at)
            && callees.iter().any(|&(a, sig)| {
                a == at && (sig.confidence == Confidence::Unknown || sig.ret_pending)
            })
    };
    // An import declared with a result ([`ReturnHints::declared`]).
    let declared = |at: u64| {
        hints.declared.binary_search_by_key(&at, |&(a, _)| a).ok().map(|i| hints.declared[i].1)
    };
    // `edx` после вызова — это порча волатильного регистра, а не старшая
    // половина возврата, если только вызываемая сама не возвращает больше
    // слова (`return __alldiv(..)`, `return _time64(t)` по объявлению).
    // Неизвестная цель — не свидетель, и член своей компоненты на дне
    // неподвижной точки тоже: его ширина — та, что ещё считается.
    let wide = |r: Option<Return>| r.is_some_and(|r| r.kind == ValueKind::Int && r.size > abi.ptr);
    let wide_call = |at: u64| {
        !bottom(at)
            && (callees.iter().any(|&(a, sig)| a == at && wide(sig.ret)) || wide(declared(at)))
    };
    // Своя запись `edx` — старшая половина возврата, только если её
    // вычислили ради выхода: значение, которое функция сама читает
    // операцией (адрес, операнд, сравнение), — остаток вычисления, который
    // просто дожил до `ret` (`mov edx, [ecx+8]; mov [eax], edx; ret`).
    // x64: the same question of an own `xmm0` value (`own_float` below).
    // The same question decides whether an own integer is strong evidence
    // (`own_int` below).
    let uses = use_counts(ssa, abi.ptr);
    let is_read = |v: ValueId| uses.read(v);
    // The other register of a two-register result (`mul`/`div`: `edx:eax`).
    let hi = abi.ret_hi.unwrap_or(crate::abi::RDX);
    let phi_args = super::neighbours::phi_args(ssa);
    // Every leaf behind the phis must be a high half: compiled code sets EDX
    // on every path of a wide return, so a path where it is the entry value
    // or a call's leftover means the EDX at the exit is a leftover too.
    // A wide callee's `edx` is the high half only at an exit whose `eax`
    // leaves include that call's own result (`own_calls`,
    // [`IntLeaves::calls`]): beside an own low word (`if (t < 0) return 0;`
    // after `_time64`: `xor eax, eax; ret`, the call's `edx` left) it is a
    // leftover — a 64-bit `return 0` writes `edx` itself (`xor edx, edx`).
    let wrote_hi = |h: ValueId, hi: Varnode, own_calls: &[u64]| {
        let mut stack = vec![h];
        let mut seen = ImageHashSet::default();
        while let Some(v) = stack.pop() {
            if !seen.insert(v) {
                continue;
            }
            let def = ssa.values[v.index()];
            let for_exit = match def.origin {
                Origin::Call { at } => wide_call(at) && own_calls.contains(&at),
                Origin::Entry => false,
                Origin::Phi => {
                    stack.extend(
                        phi_args.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)),
                    );
                    false
                }
                Origin::Op => {
                    def.location == Location::Slot(hi)
                        && !is_read(v)
                        && high_half_value(ssa, defs, v, abi.ptr)
                }
            };
            if !for_exit && !matches!(def.origin, Origin::Phi) {
                return false;
            }
        }
        true
    };
    // An `eax`/`rax` leaf at an exit is the function's own integer when an
    // operation computed it, or a call whose callee returns an integer or
    // is not known; a call to a callee without an integer return leaves
    // only its clobber there, which is no result (and, where that callee's
    // `void` is grounded, evidence of none: `void_leaf`).
    // A callee nothing is known about (`Confidence::Unknown`: the
    // `Signature::bottom` of a callee in an excluded region or with a
    // refused SSA or frame, and every Salsa cycle head on its first
    // iteration) is not known: its `ret: None` is no `void`. Counted as
    // `void`, a recursive `int find(..)` nobody is known to read converged
    // to `void` — its own call, the bottom at first, erased the integer, and
    // the next iteration saw its own `void`. Nor is a member of the own
    // component at the fixpoint's bottom (`bottom` above).
    // With it, whether the callee's own evidence fits a byte
    // ([`Signature::ret_byte_fit`]) and whether its width is a guess
    // ([`Signature::ret_width_guessed`]), and whether it is an import's
    // declaration: known and confirmed.
    let callee_ret = |at: u64| {
        if bottom(at) {
            return None;
        }
        callees
            .iter()
            .find(|&&(a, sig)| a == at && sig.confidence != Confidence::Unknown)
            .map(|&(_, sig)| (sig.ret, sig.ret_byte_fit, sig.ret_width_guessed, false))
            .or_else(|| declared(at).map(|r| (Some(r), false, false, true)))
    };
    let call_at = if hints.kept.is_empty() { Default::default() } else { call_ops(ssa) };
    // x86: the values an own `edx` at an exit is computed from, where that
    // `edx` nothing reads ([`hi_feeds`]): a `mul` whose high half feeds it
    // (`mul ecx; add edx, esi; ret` of an inline 64-bit product) returns
    // both halves, and its low half is no byproduct.
    let feeds_hi = match abi.ret_hi {
        Some(hi) => {
            let leaves: Vec<ValueId> =
                points.iter().flat_map(|&(b, i)| reaching(ssa, calls, entries, b, i, hi)).collect();
            hi_feeds(ssa, defs, &phi_args, &leaves, hi, abi.ptr, &uses)
        }
        None => ImageHashSet::default(),
    };
    // A callee's `void` is evidence only where it is grounded
    // ([`ReturnHints::void_grounded`]: an import declared `void`, `free`
    // last). A callee `void` only by its own inference is neither evidence
    // of `void` nor an integer: an inference is no ground to erase another
    // function's result.
    let grounded = |at: u64| hints.void_grounded.binary_search(&at).is_ok();
    let mut void_leaf = false;
    // Over the leaves behind `v` ([`IntLeaves`]): whether one counts as an
    // own integer, whether one is a strong own integer — an operation's value
    // (a constant included) computed for the exit: no operation of this
    // function reads it ([`payload_unshared`]) — and whether every leaf is an
    // integer, a strong one or an integer callee's result handed on unread
    // (`return g(..)`). A value the function reads (an address, a stored
    // operand, a tested call result) was computed for that read and merely
    // survives to `ret`.
    // The same walk gives the width: over the leaves behind φs (`-Od` merges
    // `return g(..)` and a reload of a local into one `Return`), an integer
    // callee's result as wide as the callee returns it (where the callee
    // only guessed a narrow return, the width is a guess too:
    // [`IntLeaves::guess`]), the value before a call keeping `eax` as that
    // value; a grounded `void` or an inferred `void`/float callee's clobber
    // and an entry value carry none.
    let mut own_int = |v: ValueId| -> IntLeaves {
        let mut out = IntLeaves { all_int: true, fits: true, ..IntLeaves::default() };
        let (mut stack, mut seen) = (vec![v], ImageHashSet::default());
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            match ssa.values[x.index()].origin {
                Origin::Phi => stack
                    .extend(phi_args.get(&x).into_iter().flat_map(|a| a.iter().map(|&(_, y)| y))),
                Origin::Op => {
                    out.counts = true;
                    let s = !is_read(x) && payload_unshared(ssa, defs, x, &uses, hi, &feeds_hi);
                    out.strong |= s;
                    out.all_int &= s;
                    let w = width_of(ssa, defs, x, abi.ptr);
                    out.evidence = true;
                    if zero_written(ssa, defs, x) {
                        widen(&mut out.zero, w);
                    } else {
                        widen(&mut out.width, w);
                        let fit = w <= 1 || byte_fit(ssa, defs, x);
                        out.unfit |= !fit;
                        out.fits &= fit;
                    }
                }
                Origin::Call { at } => match callee_ret(at) {
                    Some((Some(r), fit, width_guessed, import)) if r.kind == ValueKind::Int => {
                        out.counts = true;
                        out.evidence = true;
                        out.all_int &= !is_read(x);
                        out.calls.push(at);
                        let w = r.size.min(abi.ptr);
                        // A declared result the function itself reads and
                        // leaves at an exit may be the zero its test proved
                        // (`if (!fgets(..)) return 0;` returns `rax` as it
                        // is): the declaration's width is the result's only
                        // where it is handed on unread (`return
                        // _gmtime64(t);`).
                        let guessed = if import {
                            is_read(x)
                        } else {
                            guessed_width(r, abi.ptr, width_guessed, recursive(at))
                        };
                        if guessed {
                            widen(&mut out.guess, w);
                        } else {
                            widen(&mut out.width, w);
                        }
                        // A confirmed wider return is no evidence against a
                        // byte where the callee's own value fits one: its
                        // width came from a caller handing it on.
                        out.unfit |= r.confidence == Confidence::Confirmed && w > 1 && !fit;
                        // Positive evidence of a byte only by the callee's
                        // own value or a byte it is confirmed to return.
                        out.fits &= fit || (w <= 1 && r.confidence == Confidence::Confirmed);
                    }
                    // A callee keeping `eax` (the /GS cookie check after
                    // `mov eax, 1`): the leaf is the value before the call.
                    _ if hints.kept.binary_search(&at).is_ok() => match call_at.get(&at) {
                        Some(&(bi, oi)) => {
                            stack.extend(reaching(ssa, calls, entries, bi, oi, abi.ret_int));
                        }
                        None => out.fits = false,
                    },
                    // A callee proven neither to keep `eax` nor to clobber
                    // it: the value at the exit may be the one before the
                    // call, so the callee's `void` is no evidence — the leaf
                    // counts as a callee not known. Its width is a full
                    // register — the value before the call or a clobber of a
                    // width nobody knows — but only a guess
                    // ([`IntLeaves::guess`]): a reading caller confirms the
                    // kind, not a width this leaf alone decides.
                    // Into the own component at the bottom too: the value before
                    // the call is none of the fixpoint's, and no byte.
                    _ if hints.unproven.binary_search(&at).is_ok() => {
                        out.counts = true;
                        out.all_int = false;
                        out.fits = false;
                        widen(&mut out.guess, abi.ptr);
                    }
                    _ if grounded(at) => {
                        void_leaf = true;
                        out.all_int = false;
                        out.skipped = true;
                        out.fits = false;
                    }
                    Some(_) => {
                        out.all_int = false;
                        out.skipped = true;
                        out.fits = false;
                    }
                    // Into the own component at the bottom: the value being
                    // computed — no width, no byte either way.
                    None if bottom(at) => {
                        out.counts = true;
                        out.all_int = false;
                        out.bottom = true;
                    }
                    // Not known (an indirect call, an excluded or refused
                    // callee): no evidence of a byte, and a full register of
                    // a width nobody knows — a guess, as a call not proven to
                    // keep `eax`: a reading caller confirms the kind, not this
                    // width.
                    None => {
                        out.counts = true;
                        out.all_int = false;
                        out.fits = false;
                        widen(&mut out.guess, abi.ptr);
                    }
                },
                Origin::Entry => {
                    out.skipped = true;
                    out.fits = false;
                }
            }
        }
        out
    };
    // x64 `xmm0` leaf: an operation's value, or a call whose callee returns
    // a float (or is not known, when a caller needs a float). A sixteen-byte block value — loaded whole
    // (`movups xmm0, [rdx]` copying a `TValue` in `lua_gettable`) or stored
    // whole (`xorps xmm0, xmm0; movups [rcx], xmm0` zeroing a struct) — is
    // scratch, not a scalar result: a `double` moves by `movsd` (an 8-byte
    // lane).
    let own_float = |v: ValueId| -> FloatLeaf {
        let (mut stack, mut seen) = (vec![v], ImageHashSet::default());
        let mut found = FloatLeaf::None;
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            match ssa.values[x.index()].origin {
                Origin::Phi => stack
                    .extend(phi_args.get(&x).into_iter().flat_map(|a| a.iter().map(|&(_, y)| y))),
                Origin::Op if block_value(ssa, defs, x) => {}
                // As an own `edx`: a value the function itself reads by an
                // operation (directly or through a φ that is read) may have
                // been computed for that read and merely survive to `ret`.
                // Loaded, it is a value moved through `xmm0` — the key
                // `double` of `luaH_newkey` (`movsd xmm0, [key]; ucomisd
                // xmm0, xmm0`, the NaN check), `-Od` `lua_pushnumber`'s
                // reload of its argument for the store — and no evidence.
                // Computed and read by an operation (`d = sqrt(v); if (d >
                // *max) *max = d; return d;`), it is weak evidence
                // ([`FloatLeaf::Read`]): a result is read too, so the exits
                // decide. Computed and only stored ([`stored_only`]), it is
                // no evidence: `x = a * b; g_total = x; return x;` and `void
                // f(double x, double *o) { *o = x * x; }` are the same code,
                // and `-Od` leaves every stored temporary in `xmm0` so — a
                // caller reading `xmm0` decides.
                // Read either as the register or as the value under it
                // (`mulsd` writes the low lane into the slot by a `Piece`,
                // and a `movsd [m], xmm0` stores the product itself).
                Origin::Op
                    if is_read(x) || !payload_unshared(ssa, defs, x, &uses, hi, &feeds_hi) =>
                {
                    if !loaded(ssa, defs, x) && !stored_only(ssa, defs, x) {
                        found = FloatLeaf::Read;
                    }
                }
                Origin::Op => return FloatLeaf::Own,
                // Unlike `rax`, a callee nothing is known about is skipped
                // here, not counted: no rule makes a `void` callee's `xmm0`
                // erase a float, so the bottom cannot force a wrong `void`,
                // while counted it made the leftover `xmm0` of every
                // recursive function a `double` from the cycle head's first
                // iteration on (`reallymarkobject`, then its callers).
                // An import's declaration is its callee's signature
                // ([`ReturnHints::declared`], a `void` one
                // [`ReturnHints::void_grounded`]): a declared `double`
                // (`sqrt`, `strtod`) is a float result, any other's `xmm0`
                // a clobber.
                Origin::Call { at } => {
                    let ret = callees
                        .iter()
                        .find(|&&(a, _)| a == at)
                        .map(|&(_, sig)| sig.ret)
                        .or_else(|| declared(at).map(Some))
                        .or_else(|| grounded(at).then_some(None));
                    match ret {
                        Some(Some(r)) if r.kind != ValueKind::Float => {}
                        Some(Some(_)) => return FloatLeaf::Own,
                        // A callee not known (an indirect call): its `xmm0`
                        // passed through is no own evidence — as `ST0` on x86
                        // ([`super::x87::moved_only`]) — unless some caller is
                        // known to need a float (`luaM_free_` came out `double`
                        // from `frealloc`'s leftover, forwarded by callers up to
                        // the exported API).
                        None => {
                            if hints.float_demand == Demand::Read {
                                return FloatLeaf::Own;
                            }
                        }
                        Some(None) => {}
                    }
                }
                Origin::Entry => {}
            }
        }
        found
    };
    // Own evidence for EDX:EAX holds only when it holds at every exit.
    let mut wide_everywhere = abi.ret_hi.is_some();
    // The integer's width: the widest leaf of a known width (`int`), and the
    // widest zero written (`int_zero`, `xor eax, eax`), which decides only
    // where no leaf is skipped ([`IntLeaves::skipped`]): beside a callee's
    // clobber or an entry value a lone zero is as likely `return NULL;` as
    // `return 0;`, and the width falls back to a full register.
    let (mut int, mut int_zero, mut int_skipped): (Option<u16>, Option<u16>, bool) =
        (None, None, false);
    // The widest width only guessed ([`IntLeaves::guess`]): a reading caller
    // confirms the kind, not a width the guess alone decides.
    let mut int_guess: Option<u16> = None;
    // Some leaf is known wider than a byte ([`IntLeaves::unfit`]); every
    // leaf is positive evidence of one ([`IntLeaves::fits`]), and some leaf
    // was seen at all.
    let mut int_unfit = false;
    let (mut int_fits, mut int_fit_seen) = (true, false);
    // Some leaf is a call or tail into the own component at the fixpoint's
    // bottom ([`IntLeaves::bottom`]).
    let mut int_bottom = false;
    let mut float: Option<u16> = None;
    let mut never = 0usize;
    // Every leaf at the exits is an integer (`own_int`: a strong own one or
    // an integer callee's result handed on); some leaf is a strong one.
    let (mut int_everywhere, mut strong_somewhere) = (true, false);
    // A function with `Return`s takes its exits from them alone, but a tail
    // beside them into a target without an integer return is an exit not
    // known to return an integer (`luaK_exp2val`: `jmp luaK_dischargevars`
    // beside the body of `luaK_exp2anyreg` its `jne` merged in, which
    // returns an integer). Like a call leaf of an inferred `void` callee
    // (`own_int`), it is no evidence of `void` either: only a grounded
    // `void` is, and a target this image found is never grounded.
    if !exits.assumed && !points.is_empty() {
        int_everywhere &= !exits.balanced_tails.iter().any(|&at| {
            callees.iter().any(|&(a, sig)| {
                a == at
                    && !bottom(at)
                    && sig.confidence != Confidence::Unknown
                    && !sig.noreturn
                    && sig.ret.is_none()
            })
        });
        // Nor is such a tail positive evidence of a byte unless its target
        // is ([`IntLeaves::fits`]): a target not known or one returning no
        // byte of its own leaves the exit's value unknown. A target of the
        // own component still at the fixpoint's bottom is no evidence either
        // way: a recursive `return f(..)` by a tail beside a byte `return`
        // settles on a byte while `f`'s result, once known, fits one.
        int_fits &=
            exits.balanced_tails.iter().all(|&at| match callees.iter().find(|&&(a, _)| a == at) {
                Some(&(_, sig)) if sig.noreturn => true,
                _ if bottom(at) => true,
                Some(&(_, sig)) if sig.confidence != Confidence::Unknown => {
                    sig.ret.is_some_and(|r| {
                        r.kind == ValueKind::Int
                            && (sig.ret_byte_fit
                                || (r.size <= 1 && r.confidence == Confidence::Confirmed))
                    })
                }
                _ => false,
            });
    }
    // x64: the width of the `xmm0` values this function also reads
    // ([`FloatLeaf::Read`]), and whether some exit has no own `xmm0`
    // evidence at all.
    let (mut float_read, mut float_bare): (Option<u16>, bool) = (None, false);
    for &(block, index) in points {
        // Хвостовой переход в функцию с известной сигнатурой: результат
        // выхода — её результат (`return g(..)`), а не то, что лежит в
        // `eax` у перехода (остаток прежнего вызова, который `g` затрёт).
        let op = &ssa.blocks[block].ops[index];
        let tail = op.code != OpCode::Return;
        let tail_bottom = tail && bottom(op.addr);
        // The bottom proves no high half either: `wide_everywhere` is own
        // evidence of one at every exit, and this exit has none.
        if tail_bottom {
            wide_everywhere = false;
        }
        let mirrored = tail_callee_ret(ssa, callees, &exits.balanced_tails, block, index);
        // A pending member's result is no target's result yet: as its
        // bottom, a tail into it mirrors nothing (below).
        let mirrored = mirrored.filter(|m| !tail_bottom || matches!(m, TailRet::Never));
        match mirrored {
            Some(TailRet::Never) => {
                never += 1;
                continue;
            }
            Some(TailRet::Returns(r, fit, width_guessed)) => {
                match r {
                    Some(r) if r.kind == ValueKind::Int => {
                        // The word, as at a call leaf (`own_int`); an x86
                        // `edx:eax` target's high half is `wide_everywhere`'s
                        // below. Its eight bytes as the guess, callers
                        // ignoring `edx` narrowed the result to the word and
                        // the guess matched it no more: `Int:4 Confirmed` by
                        // a tail on a width only the target's indirect call
                        // guessed, `Hypothesis` by `call g; ret`.
                        let w = r.size.min(abi.ptr);
                        if guessed_width(r, abi.ptr, width_guessed, recursive(op.addr)) {
                            widen(&mut int_guess, w);
                        } else {
                            widen(&mut int, w);
                        }
                        int_unfit |= r.confidence == Confidence::Confirmed && r.size > 1 && !fit;
                        int_fits &= fit || (r.size <= 1 && r.confidence == Confidence::Confirmed);
                        int_fit_seen = true;
                        wide_everywhere &= r.size > abi.ptr;
                    }
                    // A target without an integer result: no integer at this
                    // exit (and, as at a call leaf, no grounded `void`) — a
                    // skipped leaf, as a call leaf of such a callee: a lone
                    // zero elsewhere decides no width.
                    Some(r) => {
                        widen(&mut float, r.size);
                        int_skipped = true;
                        int_fits = false;
                    }
                    None => {
                        wide_everywhere = false;
                        int_everywhere = false;
                        int_skipped = true;
                        int_fits = false;
                    }
                }
                continue;
            }
            None => {}
        }
        // A tail whose target is not known: `eax` at the jump is what the
        // target will overwrite, no evidence of a byte — a recursive `return
        // f(..)` by a tail would otherwise settle on its own leftover. Into
        // the own component at the fixpoint's bottom, no evidence at all:
        // the leftover decides neither a byte nor a width — the exit's value
        // is the one the fixpoint is computing ([`IntLeaves::bottom`]).
        int_fits &= !tail || tail_bottom;
        if tail_bottom {
            int_bottom = true;
            int_everywhere = false;
        }
        // Into a found function whose result this tail does not mirror (its
        // signature not known — an excluded region, a refused SSA or frame —
        // or the jump not proven balanced): the target's result, read as a
        // call leaf of a callee not known (`own_int`) — a full register of a
        // width nobody knows, a guess, no byte and no high half. The `eax` at
        // the jump is no own evidence: a leftover (`lea rax, [rcx+8]`) was a
        // sure width, the entry value a full register a reader confirmed
        // (`Int:8 Confirmed` by `jmp h`, `Hypothesis` by `call h; ret`). A
        // jump out of the found functions (a shared epilogue) leaves `eax`
        // as the result: walked as at a `Return`.
        let unknown_target =
            tail && !tail_bottom && callees.iter().any(|&(a, sig)| a == op.addr && !sig.noreturn);
        if unknown_target {
            widen(&mut int_guess, abi.ptr);
            int_fits = false;
            int_everywhere = false;
            wide_everywhere = false;
        }
        // Целое: версия `rax`/`eax`, доходящая до выхода.
        for v in reaching(ssa, calls, entries, block, index, abi.ret_int) {
            if tail_bottom || unknown_target {
                break;
            }
            if is_entry_of(ssa, v, abi.ret_int) {
                int_skipped = true;
                int_fits = false;
                continue;
            }
            let leaves = own_int(v);
            int_everywhere &= leaves.all_int;
            int_skipped |= leaves.skipped;
            int_unfit |= leaves.unfit;
            int_fits &= leaves.fits;
            int_fit_seen |= leaves.evidence;
            int_bottom |= leaves.bottom;
            if let Some(w) = leaves.guess {
                widen(&mut int_guess, w);
            }
            if !leaves.counts {
                continue;
            }
            strong_somewhere |= leaves.strong;
            if let Some(hi) = abi.ret_hi {
                let his = reaching(ssa, calls, entries, block, index, hi);
                wide_everywhere &=
                    !his.is_empty() && his.iter().all(|&h| wrote_hi(h, hi, &leaves.calls));
            }
            if let Some(w) = leaves.width {
                widen(&mut int, w);
            }
            if let Some(w) = leaves.zero {
                widen(&mut int_zero, w);
            }
        }

        // Вещественное: `xmm0`, если он есть у этой разрядности.
        let Some(ret_float) = abi.ret_float else { continue };
        // x64: a tail whose target's signature is not known leaves `xmm0`
        // as the target's first float argument as likely as a result (`jmp
        // sqrt` after computing its argument): no own evidence, a bare exit.
        if abi.bits == 64 && tail {
            float_bare = true;
            continue;
        }
        let mut float_here = false;
        for v in reaching(ssa, calls, entries, block, index, ret_float) {
            if is_entry_of(ssa, v, ret_float) {
                continue;
            }
            // x86 `ST0`: a stack value an x87 pop moved there, or a callee's
            // result passed through, is no result of this function.
            if abi.bits == 32 && super::x87::moved_only(ssa, defs, v) {
                continue;
            }
            // x64 `xmm0`: as for `rax`, a call whose callee returns no
            // float leaves only its clobber there (`lua_setfield` came out
            // `double` from a `void` callee's `xmm0` once its `rax` was
            // known to be a clobber too).
            let width = width_of(ssa, defs, v, 8);
            if abi.bits == 64 {
                match own_float(v) {
                    FloatLeaf::None => continue,
                    FloatLeaf::Read => {
                        float_here = true;
                        widen(&mut float_read, width);
                        continue;
                    }
                    FloatLeaf::Own => {}
                }
            }
            float_here = true;
            widen(&mut float, width);
        }
        float_bare |= !tail && !float_here;
    }
    // Every integer leaf a call or tail into the own component at the
    // fixpoint's bottom, nothing else seen ([`Signature::ret_pending`]): the
    // own component's callers read this result as the bottom itself.
    let pending = int_bottom
        && int_fits
        && !int_fit_seen
        && !int_unfit
        && !int_skipped
        && int.is_none()
        && int_zero.is_none()
        && int_guess.is_none();
    // The widths of leaves known for sure, zeros aside: a guessed width
    // decides only where it exceeds them.
    let sure = int;
    if let Some(g) = int_guess {
        widen(&mut int, g);
    }
    if let Some(z) = int_zero {
        int = Some(match int {
            Some(w) => w.max(z),
            None if int_skipped => abi.ptr,
            None => z,
        });
    }
    // Only the bottom behind the integer: a register of a width the fixpoint
    // has not found — a guess, never a confirmed width.
    if int.is_none() && int_bottom {
        widen(&mut int_guess, abi.ptr);
        int = int_guess;
    }
    // The word's width rests on a guess ([`Signature::ret_width_guessed`]):
    // the widest guess is the width and exceeds every leaf known for sure,
    // the rule by which `caller_return::decide` confirms no width — taken
    // before `edx:eax` widens it: a caller handing an x86 wide result on
    // takes its low word.
    let word_guessed = int_guess.is_some_and(|g| int == Some(g) && sure.is_none_or(|s| g > s));
    // x64: a computed `xmm0` value the function also reads is a result where
    // every exit has own `xmm0` evidence; where some exit has none (it leaves
    // `xmm0` as it came or as a callee left it), the read value is a
    // leftover of its own path. Counted there, one such leftover makes the
    // function a `double`, and every caller forwarding its `xmm0` up to the
    // exported API one (`luaH_newkey` → `lua_seti`, `auxsort`).
    if !float_bare && let Some(w) = float_read {
        widen(&mut float, w);
    }

    // Every exit is a tail into a function that never returns: this one
    // never returns either, and has no result for a caller to read (a
    // caller "reading" it reads dead code — `luaL_error` → `lua_error` came
    // out `Int:8 Confirmed` through `return luaL_error(..)` in readers).
    if !points.is_empty() && never == points.len() {
        return InferredReturn::default();
    }

    // `edx:eax`: старшая половина написана у каждого выхода — восемь байт.
    if wide_everywhere && int.is_some() {
        int = Some(8);
    }

    // Positive evidence of a byte at every leaf ([`IntLeaves::fits`]), some
    // leaf seen: what lets the callers reading only `al` narrow this
    // function, and what [`Signature::ret_byte_fit`] hands to its own
    // callers. Not the mere lack of a wider leaf: a caller masking an `int`
    // (`test al, 4`) or storing its low byte (`mov [m], al`) reads a byte
    // of a value nobody knows (an indirect call's, a guess) as well.
    let byte_fit = int_fits && int_fit_seen && !int_unfit;
    let ret = super::caller_return::decide(
        abi,
        callers,
        hints,
        OwnReturn {
            int,
            float,
            sure,
            int_guess,
            strong_somewhere,
            int_everywhere,
            void_leaf,
            byte_fit,
        },
    );
    // Whether the own evidence fits a byte, whatever the callers decided
    // ([`Signature::ret_byte_fit`]): the same positive evidence — and only
    // of an integer no wider than a register: an `edx:eax` result carries a
    // high word of its own.
    let fits = byte_fit && ret.is_some_and(|r| r.kind == ValueKind::Int && r.size <= abi.ptr);
    let width_guessed = word_guessed
        && ret.is_some_and(|r| r.kind == ValueKind::Int && r.confidence != Confidence::Confirmed);
    InferredReturn { ret, byte_fit: fits, pending, width_guessed }
}

/// What [`infer_return`] says of the return: the [`Signature`] fields of
/// the same names.
#[derive(Default)]
pub(super) struct InferredReturn {
    pub(super) ret: Option<Return>,
    /// [`Signature::ret_byte_fit`].
    pub(super) byte_fit: bool,
    /// [`Signature::ret_pending`].
    pub(super) pending: bool,
    /// [`Signature::ret_width_guessed`].
    pub(super) width_guessed: bool,
}

/// Whether an integer callee's result `r`, by a call or a tail, gives this
/// function only a guessed width ([`IntLeaves::guess`]): a width the callee
/// did not confirm and only guessed (`width_guessed`,
/// [`Signature::ret_width_guessed`]: an indirect call's full register
/// forwarded — `return g(s)` of such a `g`, and every level above), or one
/// narrower than a register. Into the own component (`recursive`), any
/// width it did not confirm: the component's width is the one the fixpoint
/// computes, and a guess handed round the cycle confirms nothing (an
/// indirect base case's full register came back `Confirmed`). Outside it, a
/// `Hypothesis` full register that only lacks a reading caller stays a sure
/// width: the callee's first reader would confirm it as it is.
fn guessed_width(r: Return, ptr: u16, width_guessed: bool, recursive: bool) -> bool {
    r.confidence != Confidence::Confirmed && (width_guessed || r.size < ptr || recursive)
}

/// Входное ли это значение того же слота — то есть «регистр не тронут».
pub(super) fn is_entry_of(ssa: &SsaFunc, v: ValueId, slot: Varnode) -> bool {
    let def = ssa.values[v.index()];
    def.origin == Origin::Entry && def.location == Location::Slot(slot)
}

/// Неволатильные регистры, доходящие до каждого `Return` входным значением
/// — прямо или восстановленные из своего слота `Saved`.
#[allow(clippy::too_many_arguments)]
pub(super) fn preserved(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    points: &[(usize, usize)],
    meter: &mut Meter,
) -> Result<Vec<Varnode>, Exhausted> {
    if points.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for &r in abi.nonvolatile {
        meter.spend_ops(1)?;
        let kept = points.iter().all(|&(block, index)| {
            reaching(ssa, calls, entries, block, index, r)
                .iter()
                .all(|&v| is_entry_of(ssa, v, r) || restores(ssa, frame, defs, v, r))
        });
        if kept {
            out.push(r);
        }
    }
    Ok(out)
}

/// Восстановлено ли значение `v` из слота `Saved { reg }`: `Load` по адресу
/// `Known(k)` — возможно, через `Copy`, который оставляет после себя
/// протяжка копий на `pop reg`.
pub(super) fn restores(
    ssa: &SsaFunc,
    frame: &Frame,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    reg: Varnode,
) -> bool {
    let mut cur = v;
    for _ in 0..ssa.values.len() {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        match op.code {
            OpCode::Copy => match op.inputs.first().and_then(as_value) {
                Some(next) => cur = next,
                None => return false,
            },
            OpCode::Load => {
                let Some(addr) = op.inputs.first().and_then(as_value) else { return false };
                let Some(Rel::Known(k)) = frame.rel.get(addr.index()).copied() else {
                    return false;
                };
                return slot_at(frame, k).is_some_and(|s| s.kind == SlotKind::Saved { reg });
            }
            _ => return false,
        }
    }
    false
}

/// Что хвостовой выход говорит о возврате ([`tail_callee_ret`]).
enum TailRet {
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
/// `luaD_callnoyield`, whose wrong `Int` is `ccall`'s). Со смещённым SP цель
/// возвращается не в вызывающего этой функции так, как вернулась бы эта.
/// `None` — не такой выход или сигнатура цели — незнание
/// (`Confidence::Unknown`): решает вывод по `eax` у перехода.
fn tail_callee_ret(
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

/// Не возвращает ли функция управление — по форме её выходов.
pub(super) fn noreturn(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<bool, Exhausted> {
    if !frame.tails.is_empty() {
        return Ok(false);
    }
    for b in &ssa.blocks {
        for op in &b.ops {
            meter.spend_ops(1)?;
            if matches!(op.code, OpCode::Return | OpCode::BranchInd) {
                return Ok(false);
            }
        }
    }
    for b in &ssa.blocks {
        if !b.succs.is_empty() {
            continue;
        }
        // Последняя инструкция блока, а не последняя операция: за `Call`
        // построитель кладёт ещё сдвиг SP с тем же адресом.
        let Some(last) = b.ops.last().map(|op| op.addr) else { return Ok(false) };
        let ends_in_call = b
            .ops
            .iter()
            .rev()
            .take_while(|op| op.addr == last)
            .any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_)));
        if !ends_in_call {
            return Ok(false);
        }
    }
    Ok(true)
}
