//! Выходы функции, тип возврата, сохранённые регистры и noreturn — для вывода сигнатуры.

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
) -> Option<Return> {
    let points = exits.points.as_slice();
    let demand = hints.demand;
    // `edx` после вызова — это порча волатильного регистра, а не старшая
    // половина возврата, если только вызываемая сама не возвращает больше
    // слова (`return __alldiv(..)`). Неизвестная цель — не свидетель.
    let wide_call = |at: u64| {
        callees.iter().any(|&(a, sig)| {
            a == at && sig.ret.is_some_and(|r| r.kind == ValueKind::Int && r.size > abi.ptr)
        })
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
    let wrote_hi = |h: ValueId, hi: Varnode| {
        let mut stack = vec![h];
        let mut seen = ImageHashSet::default();
        while let Some(v) = stack.pop() {
            if !seen.insert(v) {
                continue;
            }
            let def = ssa.values[v.index()];
            let for_exit = match def.origin {
                Origin::Call { at } => wide_call(at),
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
    // the next iteration saw its own `void`.
    let callee_ret = |at: u64| {
        callees
            .iter()
            .find(|&&(a, sig)| a == at && sig.confidence != Confidence::Unknown)
            .map(|&(_, sig)| sig.ret)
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
        let mut out = IntLeaves { all_int: true, ..IntLeaves::default() };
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
                    if zero_written(ssa, defs, x) {
                        widen(&mut out.zero, w);
                    } else {
                        widen(&mut out.width, w);
                    }
                }
                Origin::Call { at } => match callee_ret(at) {
                    Some(Some(r)) if r.kind == ValueKind::Int => {
                        out.counts = true;
                        out.all_int &= !is_read(x);
                        let w = r.size.min(abi.ptr);
                        if r.confidence != Confidence::Confirmed && w < abi.ptr {
                            widen(&mut out.guess, w);
                        } else {
                            widen(&mut out.width, w);
                        }
                    }
                    // A callee keeping `eax` (the /GS cookie check after
                    // `mov eax, 1`): the leaf is the value before the call.
                    _ if hints.kept.binary_search(&at).is_ok() => {
                        if let Some(&(bi, oi)) = call_at.get(&at) {
                            stack.extend(reaching(ssa, calls, entries, bi, oi, abi.ret_int));
                        }
                    }
                    // A callee proven neither to keep `eax` nor to clobber
                    // it: the value at the exit may be the one before the
                    // call, so the callee's `void` is no evidence — the leaf
                    // counts as a callee not known. Its width is a full
                    // register — the value before the call or a clobber of a
                    // width nobody knows — but only a guess
                    // ([`IntLeaves::guess`]): a reading caller confirms the
                    // kind, not a width this leaf alone decides.
                    _ if hints.unproven.binary_search(&at).is_ok() => {
                        out.counts = true;
                        out.all_int = false;
                        widen(&mut out.guess, abi.ptr);
                    }
                    _ if grounded(at) => {
                        void_leaf = true;
                        out.all_int = false;
                        out.skipped = true;
                    }
                    Some(_) => {
                        out.all_int = false;
                        out.skipped = true;
                    }
                    None => {
                        out.counts = true;
                        out.all_int = false;
                        widen(&mut out.width, abi.ptr);
                    }
                },
                Origin::Entry => out.skipped = true,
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
                Origin::Call { at } => {
                    match callees.iter().find(|&&(a, _)| a == at).map(|&(_, sig)| sig.ret) {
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
                    && sig.confidence != Confidence::Unknown
                    && !sig.noreturn
                    && sig.ret.is_none()
            })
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
        match tail_callee_ret(ssa, callees, &exits.balanced_tails, block, index) {
            Some(TailRet::Never) => {
                never += 1;
                continue;
            }
            Some(TailRet::Returns(r)) => {
                match r {
                    Some(r) if r.kind == ValueKind::Int => {
                        if r.confidence != Confidence::Confirmed && r.size < abi.ptr {
                            widen(&mut int_guess, r.size);
                        } else {
                            widen(&mut int, r.size);
                        }
                        wide_everywhere &= r.size > abi.ptr;
                    }
                    // A target without an integer result: no integer at this
                    // exit (and, as at a call leaf, no grounded `void`) — a
                    // skipped leaf, as a call leaf of such a callee: a lone
                    // zero elsewhere decides no width.
                    Some(r) => {
                        widen(&mut float, r.size);
                        int_skipped = true;
                    }
                    None => {
                        wide_everywhere = false;
                        int_everywhere = false;
                        int_skipped = true;
                    }
                }
                continue;
            }
            None => {}
        }
        let tail = ssa.blocks[block].ops[index].code != OpCode::Return;
        // Целое: версия `rax`/`eax`, доходящая до выхода.
        for v in reaching(ssa, calls, entries, block, index, abi.ret_int) {
            if is_entry_of(ssa, v, abi.ret_int) {
                int_skipped = true;
                continue;
            }
            let leaves = own_int(v);
            int_everywhere &= leaves.all_int;
            int_skipped |= leaves.skipped;
            if let Some(w) = leaves.guess {
                widen(&mut int_guess, w);
            }
            if !leaves.counts {
                continue;
            }
            strong_somewhere |= leaves.strong;
            if let Some(hi) = abi.ret_hi {
                let his = reaching(ssa, calls, entries, block, index, hi);
                wide_everywhere &= !his.is_empty() && his.iter().all(|&h| wrote_hi(h, hi));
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
        return None;
    }

    // `edx:eax`: старшая половина написана у каждого выхода — восемь байт.
    if wide_everywhere && int.is_some() {
        int = Some(8);
    }

    // x86 `edx:eax`: вызывающие сильнее своих признаков и тут. Компилятор
    // не читает после вызова испорченный регистр — читающий `edx` видел
    // старшую половину возврата. Вызывающие есть, и ни один `edx` не читает
    // и не отдаёт дальше в свой выход — возврат слово, а `edx` у выхода —
    // остаток вычисления (`mov edx, [ecx+8]` по дороге).
    let hi_read = callers.iter().any(|c| c.ret_hi == HighHalf::Read);
    if abi.ret_hi.is_some() {
        if hi_read {
            int = Some(int.map_or(8, |w| w.max(8)));
        } else if !callers.is_empty() && callers.iter().all(|c| c.ret_hi == HighHalf::Unused) {
            int = int.map(|w| w.min(abi.ptr));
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
    // known here, so it leaves the width to the own evidence.
    let byte_read = !hi_read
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
    if byte_read && from_callers == Some(ValueKind::Int) {
        int = Some(1);
    }
    // The width rests on a guess ([`IntLeaves::guess`]) where the widest
    // guessed width is the width and exceeds every leaf known for sure: a
    // guessed callee leaf beside an own leaf of the same width decides
    // nothing.
    let width_guessed = int_guess.is_some_and(|g| int == Some(g) && sure.is_none_or(|s| g > s));
    let width = |kind: ValueKind| match kind {
        ValueKind::Int => int.unwrap_or(abi.ptr),
        ValueKind::Float => float.unwrap_or(8),
    };
    match (from_callers, int, float) {
        (Some(kind), _, _) => {
            let size = width(kind);
            // A wide x86 return is confirmed only by a caller that reads EDX;
            // a changed EDX alone is own-code evidence, and consuming EAX
            // cannot promote that guessed width to confirmed. Nor a width
            // that rests on a guess ([`IntLeaves::guess`]: `return g(..)` of
            // a `Hypothesis` `Int:4`, a call not proven to keep `eax`).
            let wide_guess = abi.bits == 32 && size > abi.ptr && !hi_read;
            let confidence = if kind == ValueKind::Int && (wide_guess || width_guessed) {
                Confidence::Hypothesis
            } else {
                Confidence::Confirmed
            };
            Some(Return { kind, size, confidence })
        }
        (None, Some(size), _) => {
            Some(Return { kind: ValueKind::Int, size, confidence: Confidence::Hypothesis })
        }
        (None, None, Some(size)) => {
            Some(Return { kind: ValueKind::Float, size, confidence: Confidence::Hypothesis })
        }
        (None, None, None) => None,
    }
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
    /// Возврат цели (`None` — цель ничего не возвращает).
    Returns(Option<Return>),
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
    Some(TailRet::Returns(sig.ret))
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
