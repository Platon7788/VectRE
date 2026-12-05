//! Тип возврата функции по её выходам — для вывода сигнатуры.

use super::byte_fit::byte_fit;
use super::caller_return::OwnReturn;
use super::edx_calls::CallKind;
use super::exit_values::{
    FloatLeaf, IntLeaves, block_value, hi_feeds, high_half_value, left_over, loaded,
    payload_unshared, stored_only, use_counts, widen, width_of, zero_written,
};
use super::kept_edx::{CallEdx, EdxAtExits, EdxCall, EdxScope, ExitEdx, edx_at_exits};
use super::tail_ret::{TailRet, guessed_width, tail_callee_ret};
use super::word_pair::{LowWord, low_word, pair_high};
use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn infer_return(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    exits: &Exits,
    callers: &[CallerSite],
    callees: &[(u64, &Signature)],
    hints: &ReturnHints,
) -> InferredReturn {
    // The exits the result is inferred at: the `Return`s and the tails
    // beside them ([`Exits::side`]), or without a `Return` its tails.
    let points: Vec<(usize, usize)> = exits.points.iter().chain(&exits.side).copied().collect();
    let points = points.as_slice();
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
    // Proof of a high half no caller keeps ([`super::kept_edx`]): only a
    // confirmed `edx:eax` — a `Hypothesis` eight bytes may rest on the same
    // doubt of a caller's own `edx` one level down.
    let wide_sure =
        |r: Option<Return>| wide(r) && r.is_some_and(|r| r.confidence == Confidence::Confirmed);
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
    // An own write is the high half where it is a product's upper word or a
    // constant ([`high_half_value`]), or the high half of a double-word
    // operation whose low half is the `eax` at the exit, `lo` ([`pair_high`]:
    // `sbb edx, ebx`, `shr edx, cl` beside `shrd eax, edx, cl`, `mov edx,
    // [ebp-4]` beside `mov eax, [ebp-8]`). What `lo` is computed from is
    // walked once for the exit (`lo_word`), not once per `edx` leaf: a `-Od`
    // switch's K-argument φs made that K² steps.
    let wrote_hi = |h: ValueId,
                    hi: Varnode,
                    own_calls: &[u64],
                    lo: ValueId,
                    lo_word: &std::cell::OnceCell<LowWord>| {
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
                        && (high_half_value(ssa, defs, v, abi.ptr)
                            || pair_high(
                                ssa,
                                defs,
                                &phi_args,
                                v,
                                lo_word.get_or_init(|| low_word(ssa, defs, &phi_args, lo)),
                                abi.ptr,
                            ))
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
    // What a `Confirmed` return rests on ([`super::proof`]): every callee's
    // or tail target's fact counted as proof, with whether it is proven.
    let facts: std::cell::RefCell<Vec<RetFact>> = std::cell::RefCell::new(Vec::new());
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
                // A register a helper changed: a clobber, as after a call.
                Origin::Op if left_over(ssa, defs, x) => {
                    out.all_int = false;
                    out.skipped = true;
                    out.fits = false;
                }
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
                        let guessed =
                            if import { is_read(x) } else { guessed_width(r) || width_guessed };
                        if guessed {
                            widen(&mut out.guess, w);
                        } else {
                            widen(&mut out.width, w);
                            if !import {
                                facts.borrow_mut().push(RetFact::callee(
                                    at,
                                    ProofRole::Width,
                                    Some(r),
                                ));
                            }
                        }
                        let sure = r.confidence == Confidence::Confirmed;
                        // A confirmed wider return is no evidence against a
                        // byte where the callee's own value fits one: its
                        // width came from a caller handing it on.
                        out.unfit |= sure && w > 1 && !fit;
                        // Positive evidence of a byte only by the own value
                        // of a callee confirmed to return an integer, or a
                        // byte it is confirmed to return: a `Hypothesis`
                        // proves no byte either.
                        let byte = (fit || w <= 1) && sure;
                        out.fits &= byte;
                        if byte && !import {
                            facts.borrow_mut().push(RetFact::callee(
                                at,
                                ProofRole::ByteFit,
                                Some(r),
                            ));
                        }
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
    // Own evidence for EDX:EAX holds only when no exit is known to lack it,
    // and some exit has it (`wide_seen`). A tail into a target returning a
    // word is evidence neither way: the compiler tail-jumps only into a
    // result of the same type, so beside an exit that computes `edx` its
    // target returns `edx:eax` too, whatever its signature says of its word
    // — a word's `Confirmed` is a reader of `eax`, which says nothing of
    // `edx` (`luaV_shiftl`: `xor eax, eax; xor edx, edx; ret` beside `jmp
    // __aullshr`, whose word only its own inference and a reader of `eax`
    // gave, came out `Int:4 Confirmed`). Only the callers say no `edx` is
    // needed (`caller_return::decide`).
    let mut wide_everywhere = abi.ret_hi.is_some();
    let mut wide_seen = false;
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
    // A float width only a tail target's `Hypothesis` gives.
    let mut float_guess: Option<u16> = None;
    let mut never = 0usize;
    // Every leaf at the exits is an integer (`own_int`: a strong own one or
    // an integer callee's result handed on); some leaf is a strong one.
    let (mut int_everywhere, mut strong_somewhere) = (true, false);
    // A tail beside the `Return`s is an exit of the result as a tail
    // without them is (the loop below): `if (!p) return NULL; return g(p);`
    // by `jmp g` beside `xor eax, eax; ret` returns `g`'s pointer — read from
    // the `Return`s alone, the lone own zero was a sure `Int:4 Confirmed`.
    // Into a target without an integer return, it is an exit not known to
    // return an integer (`luaK_exp2val`: `jmp luaK_dischargevars` beside the
    // body of `luaK_exp2anyreg` its `jne` merged in) and no evidence of
    // `void` either (a target this image found is never grounded); into one
    // not known, a guessed full register, no byte. A target of the own
    // component still at the fixpoint's bottom is no evidence either way: a
    // recursive `return f(..)` by a tail beside a byte `return` settles on a
    // byte while `f`'s result, once known, fits one.
    // x64: the width of the `xmm0` values this function also reads
    // ([`FloatLeaf::Read`]), and whether some exit has no own `xmm0`
    // evidence at all.
    let (mut float_read, mut float_bare): (Option<u16>, bool) = (None, false);
    // A tail into an import declared `void` (`void_leaf` of a
    // tail; `own_int` holds that one).
    let mut void_tail = false;
    for &(block, index) in points {
        // Хвостовой переход в функцию с известной сигнатурой: результат
        // выхода — её результат (`return g(..)`), а не то, что лежит в
        // `eax` у перехода (остаток прежнего вызова, который `g` затрёт).
        let op = &ssa.blocks[block].ops[index];
        let tail = op.code != OpCode::Return;
        // `jmp [__imp_X]`, `jmp [rax+18h]`: the target's result, by the
        // import's declaration ([`ReturnHints::declared`], a `void` one
        // [`ReturnHints::void_grounded`], by the jump's address) or not
        // known. Without the exit a wrapper `return memcmp(a, b, 16);` had
        // no evidence, and a reading caller confirmed a full register.
        let indirect = op.code == OpCode::BranchInd;
        let tail_bottom = tail && bottom(op.addr);
        // A tail beside `Return`s ([`Exits::side`]) is no evidence against
        // an own high half (`wide_everywhere` above): the compiler tail-jumps
        // only into a result of the same type, so a target not known, at the
        // fixpoint's bottom or only inferred `void` returns `edx:eax` too
        // where an own exit computes `edx`. Cleared there, `__int64 f(o, x) {
        // if (o->vt) return o->vt->wide(o); return (__int64)x * 1000; }` (`jmp
        // [eax+8]` beside `imul ecx; ret`) came out `Int:4 Confirmed` by a
        // reader of `eax`. Without a `Return` the tails are the only
        // evidence, and one with none proves no high half; an import
        // declared `void` (grounded) clears it either way.
        let side_tail = tail && !exits.assumed;
        if tail_bottom && !side_tail {
            wide_everywhere = false;
        }
        let mirrored = if indirect {
            declared(op.addr)
                .map(Some)
                .or_else(|| grounded(op.addr).then_some(None))
                .map(|r| TailRet::Returns(r, false, false))
        } else {
            tail_callee_ret(ssa, callees, &exits.balanced_tails, block, index)
        };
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
                        let from_target = !indirect;
                        if (from_target && guessed_width(r)) || width_guessed {
                            widen(&mut int_guess, w);
                        } else {
                            widen(&mut int, w);
                            if from_target {
                                facts.borrow_mut().push(RetFact::callee(
                                    op.addr,
                                    ProofRole::Width,
                                    Some(r),
                                ));
                            }
                        }
                        let sure = r.confidence == Confidence::Confirmed;
                        int_unfit |= sure && r.size > 1 && !fit;
                        let byte = (fit || r.size <= 1) && sure;
                        int_fits &= byte;
                        if byte && from_target {
                            facts.borrow_mut().push(RetFact::callee(
                                op.addr,
                                ProofRole::ByteFit,
                                Some(r),
                            ));
                        }
                        int_fit_seen = true;
                        wide_seen |= r.size > abi.ptr;
                    }
                    // A target without an integer result: no integer at this
                    // exit (and, as at a call leaf, no grounded `void`) — a
                    // skipped leaf, as a call leaf of such a callee: a lone
                    // zero elsewhere decides no width.
                    // Its width as a guess where the target did not
                    // confirm it.
                    Some(r) => {
                        if !indirect && guessed_width(r) {
                            widen(&mut float_guess, r.size);
                        } else {
                            widen(&mut float, r.size);
                        }
                        int_skipped = true;
                        int_fits = false;
                    }
                    None => {
                        // An import declared `void` is a grounded one, as at
                        // a call leaf.
                        let import = indirect || grounded(op.addr);
                        void_tail |= import;
                        // An inferred `void` beside an own high half is no
                        // evidence against it (`side_tail` above).
                        if import || !side_tail {
                            wide_everywhere = false;
                        }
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
        // as the result: walked as at a `Return`. An indirect tail without a
        // declaration (an undeclared import, a vtable slot) likewise.
        let unknown_target = tail
            && !tail_bottom
            && (indirect || callees.iter().any(|&(a, sig)| a == op.addr && !sig.noreturn));
        if unknown_target {
            widen(&mut int_guess, abi.ptr);
            int_fits = false;
            int_everywhere = false;
            // No high half either, as at a call leaf of such a callee — but
            // beside `Return`s no evidence against an own one (`side_tail`).
            if !side_tail {
                wide_everywhere = false;
            }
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
                let lo_word = std::cell::OnceCell::new();
                let wrote = !his.is_empty()
                    && his.iter().all(|&h| wrote_hi(h, hi, &leaves.calls, v, &lo_word));
                wide_everywhere &= wrote;
                wide_seen |= wrote;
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
    let float_sure = float;
    if let Some(g) = float_guess {
        widen(&mut float, g);
    }
    let float_guessed =
        float_guess.is_some_and(|g| float == Some(g) && float_sure.is_none_or(|s| g > s));

    // Every exit is a tail into a function that never returns: this one
    // never returns either, and has no result for a caller to read (a
    // caller "reading" it reads dead code — `luaL_error` → `lua_error` came
    // out `Int:8 Confirmed` through `return luaL_error(..)` in readers).
    if !points.is_empty() && never == points.len() {
        return InferredReturn::default();
    }

    // `edx:eax`: старшая половина написана у каждого выхода — восемь байт.
    if wide_everywhere && wide_seen && int.is_some() {
        int = Some(8);
    }

    // Positive evidence of a byte at every leaf ([`IntLeaves::fits`]), some
    // leaf seen: what lets the callers reading only `al` narrow this
    // function, and what [`Signature::ret_byte_fit`] hands to its own
    // callers. Not the mere lack of a wider leaf: a caller masking an `int`
    // (`test al, 4`) or storing its low byte (`mov [m], al`) reads a byte
    // of a value nobody knows (an indirect call's, a guess) as well.
    let byte_fit = int_fits && int_fit_seen && !int_unfit;
    // x86: whether the function keeps `edx` — a caller reading `edx` after
    // the call reads its own value then, no high half — and whether it may
    // leave the caller's own `edx` at every exit, where such a reader proves
    // nothing ([`super::kept_edx`]). A tail beside the `Return`s is the
    // target's `edx`: a found target not known to return `edx:eax` may keep
    // it (`/LTCG` `int f(o) { if (o->k) return g(o); return o->n; }` was
    // `Int:8 Confirmed` by a caller reading its own `edx`).
    // A target or callee at the fixpoint's bottom may keep `edx` (no
    // evidence either way), and so may one whose `edx:eax` is no more than
    // a `Hypothesis`.
    let edx = abi.ret_hi.map_or(EdxAtExits::default(), |_| {
        let found = |at: u64| callees.iter().find(|&&(a, _)| a == at).map(|&(_, sig)| sig);
        let exit = |b: usize, i: usize| {
            let op = &ssa.blocks[b].ops[i];
            match op.code {
                OpCode::Return => ExitEdx::Here,
                // An indirect tail into an import declared to return
                // `edx:eax` (`jmp [__imp__time64]`): by its declaration
                // `edx` is the high half of its result.
                OpCode::BranchInd if wide_sure(declared(op.addr)) => {
                    ExitEdx::Wide(RetFact::own(op.addr, ProofRole::EdxNotOwn, true))
                }
                // Any other indirect tail: into any function of the image,
                // or an import handed the caller's own stack arguments
                // ([`super::edx_calls`]) — it may keep `edx`.
                OpCode::BranchInd => ExitEdx::MayKeep,
                _ if bottom(op.addr) => ExitEdx::MayKeep,
                _ => match tail_callee_ret(ssa, callees, &exits.balanced_tails, b, i) {
                    Some(TailRet::Never) => ExitEdx::Ignore,
                    Some(TailRet::Returns(r, ..)) if wide_sure(r) => {
                        ExitEdx::Wide(RetFact::callee(op.addr, ProofRole::EdxNotOwn, r))
                    }
                    _ if found(op.addr).is_some() => ExitEdx::MayKeep,
                    _ => ExitEdx::Here,
                },
            }
        };
        let call = |at: u64| {
            let sig = found(at);
            // A found callee's results, code not found as a function's and
            // an indirect call's (any function of the image) may be
            // anything this function's caller supplies; an import's only
            // what it is handed ([`super::edx_calls`]).
            let kind = match hints.imports.binary_search_by_key(&at, |&(a, _)| a) {
                Ok(i) if sig.is_none() => CallKind::Import(hints.imports[i].1),
                _ => CallKind::Found,
            };
            let edx = match sig {
                _ if bottom(at) => CallEdx::MayKeep,
                Some(sig) if wide_sure(sig.ret) => {
                    CallEdx::NotOwn(RetFact::callee(at, ProofRole::EdxNotOwn, sig.ret))
                }
                // An import: its `edx` is its own unless one of its inputs
                // may be the caller's — `edx` at the call among them, which
                // an import not touching it hands back; a declared
                // `edx:eax` writes it (`edx_at_exits` asks the numbering).
                None if kind != CallKind::Found => {
                    CallEdx::NotOwn(RetFact::own(at, ProofRole::EdxNotOwn, true))
                }
                _ => CallEdx::MayKeep,
            };
            EdxCall { edx, kind, declared: wide_sure(declared(at)) }
        };
        let scope = EdxScope { ssa, defs, calls, entries, phi_args: &phi_args, exits, abi, frame };
        edx_at_exits(&scope, exit, call)
    });
    let (ret, readers) = super::caller_return::decide(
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
            void_leaf: void_leaf || void_tail,
            byte_fit,
            hi_kept: edx.kept,
            hi_unsure: edx.unsure,
            float_guessed,
            float_everywhere: !float_bare,
        },
    );
    // Whether the own evidence fits a byte, whatever the callers decided
    // ([`Signature::ret_byte_fit`]): the same positive evidence — and only
    // of an integer no wider than a register: an `edx:eax` result carries a
    // high word of its own.
    let fits = byte_fit && ret.is_some_and(|r| r.kind == ValueKind::Int && r.size <= abi.ptr);
    let width_guessed = word_guessed
        && ret.is_some_and(|r| r.kind == ValueKind::Int && r.confidence != Confidence::Confirmed);
    // The facts a `Confirmed` return rests on: the callees' and tail
    // targets', the readers', and on x86 for `edx:eax` the exits leaving no
    // `edx` of the caller's.
    let proof = match ret {
        Some(r) if r.confidence == Confidence::Confirmed => {
            let mut proof = facts.into_inner();
            proof.extend(readers);
            if abi.ret_hi.is_some() && r.kind == ValueKind::Int && r.size > abi.ptr {
                proof.extend(edx.not_own);
            }
            proof.sort_unstable();
            proof.dedup();
            proof
        }
        _ => Vec::new(),
    };
    InferredReturn { ret, byte_fit: fits, pending, width_guessed, proof }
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
    /// [`Signature::ret_proof`].
    pub(super) proof: Vec<RetFact>,
}

/// Входное ли это значение того же слота — то есть «регистр не тронут».
pub(super) fn is_entry_of(ssa: &SsaFunc, v: ValueId, slot: Varnode) -> bool {
    let def = ssa.values[v.index()];
    def.origin == Origin::Entry && def.location == Location::Slot(slot)
}
