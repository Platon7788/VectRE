//! Параметры сигнатуры: соглашение, свидетельства по позициям и черновик
//! целиком ([`fill`]).

use super::*;

/// Заполнить черновик сигнатуры по шагам. Каждый шаг кладёт в `signature`
/// уже готовую часть, так что исчерпание бюджета отнимает только то, до чего
/// не дошли. `confidence` ставится последним шагом — у неполного ответа её
/// нет.
#[allow(clippy::too_many_arguments)]
pub(super) fn fill(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    hints: &ReturnHints,
    meter: &mut Meter,
    signature: &mut Signature,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), Exhausted> {
    let defs = definitions(ssa, meter)?;
    let calls = ssa.call_results();
    let entries = entry_values(ssa);
    // Returns use the SSA exits and definitions, not the inferred
    // arguments. Record this independent fact before a backward argument
    // proof can exhaust the same budget. No partially inferred parameters
    // become visible on that path.
    let exits = exits(ssa, frame, meter)?;
    let inferred =
        infer_return(ssa, frame, abi, &defs, &calls, &entries, &exits, callers, callees, hints);
    signature.ret = inferred.ret;
    signature.ret_byte_fit = inferred.byte_fit;
    signature.ret_pending = inferred.pending;
    signature.ret_width_guessed = inferred.width_guessed;
    signature.ret_proof = inferred.proof;

    let entry_slot = entry_slots(ssa);
    let va = varargs::va_floor(ssa, frame, abi, &calls, &entries);
    let callee_at: ImageHashMap<u64, &Signature> = callees.iter().copied().collect();
    let out_args = |op: &SsaOp| out_args_of(callee_at.get(&op.addr).copied());
    let used = entry_uses(ssa, frame, abi, &entry_slot, va, &out_args, meter)?;
    // Хвостовой переход отдаёт регистры цели, как вызов.
    let mut call_ops = call_ops(ssa);
    neighbours::add_tail_ops(ssa, frame, &mut call_ops);

    let flow = neighbours::Flow {
        calls: &calls,
        entries: &entries,
        entry_slot: &entry_slot,
        phis: neighbours::phi_args(ssa),
        reach: sites::EntryReach::new(ssa),
    };

    // 1. Соглашение и снятие — от них зависят номера стековых позиций.
    // Регистр, чьё входное значение доходит до подтверждённого регистрового
    // параметра вызываемого, взят так же, как прочитанный самой функцией.
    let mut taken = used.clone();
    if abi.bits == 32 {
        taken.extend(neighbours::callee_regs(ssa, callees, &call_ops, &flow));
    }
    let (convention, convention_confidence) = convention(abi, frame, &taken, callers);
    let purge = if abi.bits == 64 { 0 } else { frame.purge.unwrap_or(0) };
    signature.convention = convention;
    signature.convention_confidence = convention_confidence;
    signature.purge = purge;

    // 2. Свидетельства о параметрах: свои, от вызываемых, от вызывающих.
    let mut evidence = Evidence::default();
    own_registers(abi, convention, &used, &mut evidence);
    own_stack_slots(ssa, abi, convention, frame, va, &mut evidence);
    neighbours::from_callees(
        ssa,
        abi,
        convention,
        callees,
        &call_ops,
        &flow,
        meter,
        &mut evidence,
    )?;
    neighbours::from_tail_stack(frame, abi, convention, callees, &mut evidence);
    neighbours::add(ssa, frame, abi, convention, callees, callers, &used, va, &flow, &mut evidence);
    let regs = if abi.bits == 32 { abi.reg_args(convention).len() } else { 0 };

    // 3. Число параметров: до наибольшей позиции со свидетельством, а на
    // x86 со снятием — до точного числа, которое снял вызываемый. И то и
    // другое приходит из кадра и потому обрезается потолком.
    let mut count = evidence.count();
    if abi.bits == 32
        && matches!(
            convention,
            Convention::Stdcall
                | Convention::Fastcall
                | Convention::Thiscall
                | Convention::Vectorcall
        )
    {
        let on_stack = purge as usize / usize::from(abi.ptr);
        let total = evidence.cap(on_stack + regs);
        count = count.max(total);
    }
    if let Some(index) = evidence.dropped {
        let offset = abi.stack_arg_offset(convention, index);
        diagnostics.push(Diagnostic {
            kind: DiagnosticKind::FrameUnbalanced,
            addr: ssa.entry_addr,
            message: format!(
                "позиция параметра {index} (слот кадра {offset:?}) за потолком {MAX_PARAMS}: \
                 столько параметров не бывает — кадр прочитан неверно"
            ),
        });
    }
    // Evidence is keyed by position (a register, then a stack word); a
    // parameter wider than a word (x86 `double` at `[esp+8]`) covers the
    // next words, which are no parameters of their own — params stay
    // numbered without gaps, so after such a one the index runs behind the
    // word position.
    let mut position_of: Vec<usize> = Vec::new();
    let mut covered_to: Option<i64> = None;
    signature.params = Vec::new();
    for position in 0..count {
        let (kind, confidence) = evidence.at(position);
        let loc = param_loc(abi, convention, position, kind);
        let size = match loc {
            ParamLoc::Stack { offset } => {
                slot_at(frame, offset).and_then(|s| u16::try_from(s.size).ok()).unwrap_or(abi.ptr)
            }
            ParamLoc::Reg(_) => abi.ptr,
        };
        if let ParamLoc::Stack { offset } = loc {
            if covered_to.is_some_and(|end| offset < end) {
                continue;
            }
            covered_to = offset.checked_add(i64::from(size));
        }
        let index = signature.params.len();
        signature.params.push(Param { index, loc, kind, size, confidence });
        position_of.push(position);
    }

    if abi.bits == 32 {
        float_params::find(ssa, frame, abi, &callee_at, &mut signature.params, meter)?;
    }

    // No convention passes arguments in `eax`/`rax`; helpers written in
    // assembly do (`_aullshr`, `__chkstk`).
    if used.contains(&abi.ret_int) {
        signature.params.push(Param {
            index: signature.params.len(),
            loc: ParamLoc::Reg(abi.ret_int),
            kind: ValueKind::Int,
            size: abi.ptr,
            confidence: Confidence::Confirmed,
        });
        position_of.push(usize::MAX);
    }

    // 4. Дополнительные факты о выходах.
    signature.preserved = if exits.assumed {
        Vec::new()
    } else {
        preserved(ssa, frame, abi, &defs, &calls, &entries, &exits.points, meter)?
    };
    signature.noreturn = noreturn(ssa, frame, meter)?;
    // Out-parameters last: the least of the facts, it must not take the
    // budget from the return and the preserved registers. Out of budget
    // here, the function has none (knowing less, not wrong): the parameters
    // stay, the diagnostic says the answer is incomplete.
    let count = signature.params.len();
    let callee_sig = |at: u64| callee_at.get(&at).copied();
    let mut statuses = Vec::new();
    if abi.bits == 32
        && let Some(returns) = reservation_status::checked_returns(ssa, meter)?
    {
        let callee_status = |at| callee_sig(at).and_then(|s| s.fixed_x86_status);
        statuses = reservation_status::exit_statuses(ssa, abi, &defs, &callee_status, meter)?;
        signature.fixed_x86_status = reservation_status::fixed_status(&returns, &statuses);
    }
    let seen = out_params::Seen {
        calls: &calls,
        entries: &entries,
        callee: &callee_sig,
        exit_statuses: &statuses,
    };
    match out_params::out_params(ssa, frame, abi, convention, &seen, meter) {
        // `out_params` names a position; the parameter there keeps its index.
        Ok(out) => {
            signature.out_params = out
                .out
                .into_iter()
                .filter_map(|o| {
                    let index = position_of.iter().position(|&p| p == o.index)?;
                    (index < count).then_some(OutParam { index, size: o.size })
                })
                .collect();
            signature.reservation_access = out
                .reservations
                .into_iter()
                .filter_map(|mut access| {
                    access.index = position_of.iter().position(|&p| p == access.index)?;
                    Some(access)
                })
                .collect();
            if !signature.reservation_access.is_empty() {
                signature.ignores_entry_x86_eax =
                    reservation_eax::ignores_entry_eax(ssa, abi, meter)?;
            }
        }
        Err(e) => diagnostics.push(Diagnostic {
            kind: DiagnosticKind::BudgetExhausted,
            addr: ssa.entry_addr,
            message: format!("out-параметры не доказаны: {e}"),
        }),
    }

    // 5. Уверенность целиком — минимум по частям; у отказавшегося кадра
    // (пустой `rel`) её нет вовсе.
    signature.confidence = if frame.rel.is_empty() {
        Confidence::Unknown
    } else {
        let params_confidence =
            signature.params.iter().map(|p| p.confidence).min().unwrap_or(Confidence::Confirmed);
        let ret_confidence = signature.ret.map_or(Confidence::Confirmed, |r| r.confidence);
        let whole = convention_confidence.min(params_confidence).min(ret_confidence);
        if exits.assumed { whole.min(Confidence::Hypothesis) } else { whole }
    };
    Ok(())
}

/// Потолок числа параметров.
///
/// Настоящий прототип — ни Win64, ни x86 — до шестидесяти четырёх позиций не
/// доходит; всё, что выше, приходит из неверно прочитанного кадра: `frame`
/// называет `Arg { index }` любой прочитанный слот выше адреса возврата, и
/// одно `[esp + 0x4000_0000]` в обфусцированном или неверно разобранном коде
/// даёт позицию под триста миллионов — а с ней `Vec` на гигабайты. Обрыв по
/// памяти хуже паники, которую запрещает тотальность, поэтому позиции за
/// потолком отбрасываются, а причина называется диагностикой.
pub(super) const MAX_PARAMS: usize = 64;

/// Свидетельства по позициям — с потолком.
#[derive(Default)]
pub(super) struct Evidence {
    by_index: FxHashMap<usize, (ValueKind, Confidence)>,
    /// Наибольшая отброшенная позиция, если такие были.
    dropped: Option<usize>,
}

impl Evidence {
    /// Слить свидетельство в позицию: уверенность — максимум, род — от более
    /// уверенного (при равенстве остаётся уже записанный, то есть первый).
    /// Позиция за потолком — не параметр, а признак неверного кадра.
    pub(super) fn add(&mut self, index: usize, kind: ValueKind, confidence: Confidence) {
        if index >= MAX_PARAMS {
            self.dropped = Some(self.dropped.map_or(index, |d| d.max(index)));
            return;
        }
        match self.by_index.get_mut(&index) {
            Some(old) if confidence > old.1 => *old = (kind, confidence),
            Some(_) => {}
            None => {
                self.by_index.insert(index, (kind, confidence));
            }
        }
    }

    /// Обрезать число позиций потолком, запомнив, что обрезали.
    pub(super) fn cap(&mut self, count: usize) -> usize {
        if count > MAX_PARAMS {
            self.dropped = Some(self.dropped.map_or(count - 1, |d| d.max(count - 1)));
            return MAX_PARAMS;
        }
        count
    }

    /// Сколько позиций набралось.
    pub(super) fn count(&self) -> usize {
        self.by_index.keys().map(|i| i + 1).max().unwrap_or(0)
    }

    /// Свидетельство о позиции; пропуск — гипотеза о целом параметре.
    pub(super) fn at(&self, index: usize) -> (ValueKind, Confidence) {
        self.by_index.get(&index).copied().unwrap_or((ValueKind::Int, Confidence::Hypothesis))
    }
}

/// Собственные свидетельства из регистров: аргументный регистр, прочитанный
/// до записи, — параметр.
fn own_registers(
    abi: &Abi,
    convention: Convention,
    used: &ImageHashSet<Varnode>,
    evidence: &mut Evidence,
) {
    let int = abi.reg_args(convention);
    for (i, r) in int.iter().enumerate() {
        if used.contains(r) {
            evidence.add(i, ValueKind::Int, Confidence::Confirmed);
        }
    }
    for (i, r) in abi.float_args.iter().enumerate() {
        if used.contains(r) {
            evidence.add(i, ValueKind::Float, Confidence::Confirmed);
        }
    }
}

/// Собственные свидетельства из кадра: прочитанный слот аргумента (на Win64
/// — и домашний слот) — параметр той позиции, которую даёт соглашение.
fn own_stack_slots(
    ssa: &SsaFunc,
    abi: &Abi,
    convention: Convention,
    frame: &Frame,
    va: Option<i64>,
    evidence: &mut Evidence,
) {
    for slot in &frame.slots {
        if slot.reads == 0 || !matches!(slot.kind, SlotKind::Arg { .. } | SlotKind::Home { .. }) {
            continue;
        }
        // The variadic part of the home area ([`varargs`]), or a home slot the function
        // never spilled its register into (a local reusing it).
        if matches!(slot.kind, SlotKind::Home { .. })
            && (va.is_some_and(|f| slot.offset >= f)
                || !varargs::spills_own_register(ssa, frame, abi, slot.offset))
        {
            continue;
        }
        if let Some(index) = abi.stack_arg_index(convention, slot.offset) {
            evidence.add(index, ValueKind::Int, Confidence::Confirmed);
        }
    }
}

/// Позиция регистра среди аргументных этой функции — по обоим файлам:
/// на Win64 позиция общая, четвёртый параметр занимает либо `r9`, либо
/// `xmm3`.
pub(super) fn arg_index(abi: &Abi, convention: Convention, slot: Varnode) -> Option<usize> {
    let int = abi.reg_args(convention);
    int.iter().position(|&r| r == slot).or_else(|| abi.float_args.iter().position(|&r| r == slot))
}

/// Место параметра позиции `index`: стековый слот по соглашению, иначе
/// регистр по роду. Если регистрового файла для этого рода на этой
/// разрядности нет (вещественный аргумент на x86), место берётся из
/// целочисленного: позиция важнее файла.
fn param_loc(abi: &Abi, convention: Convention, index: usize, kind: ValueKind) -> ParamLoc {
    if let Some(offset) = abi.stack_arg_offset(convention, index) {
        return ParamLoc::Stack { offset };
    }
    let int = abi.reg_args(convention);
    let regs = match kind {
        ValueKind::Int => int,
        ValueKind::Float => abi.float_args,
    };
    regs.get(index)
        .or_else(|| int.get(index))
        .map(|&r| ParamLoc::Reg(r))
        .unwrap_or(ParamLoc::Stack { offset: i64::from(abi.ptr) * (index as i64 + 1) })
}

/// Соглашение о вызове и уверенность в нём.
fn convention(
    abi: &Abi,
    frame: &Frame,
    used: &ImageHashSet<Varnode>,
    callers: &[CallerSite],
) -> (Convention, Confidence) {
    if abi.bits == 64 {
        return (Convention::Win64, Confidence::Confirmed);
    }
    // `edx` прочитан — `fastcall` (`ecx edx`); только `ecx` — `thiscall`:
    // `this` в `ecx`, остальное на стеке. Для одного регистрового аргумента
    // оба соглашения — один и тот же машинный контракт, а `edx` в нём не
    // параметр; модель `fastcall` вписывала его каждому методу C++.
    let ecx = used.contains(&abi.fastcall_args[0]);
    let edx = abi.fastcall_args[1..].iter().any(|r| used.contains(r));
    let regs = match (ecx, edx) {
        (_, true) => Some(Convention::Fastcall),
        (true, false) => Some(Convention::Thiscall),
        (false, false) => None,
    };
    let cleans = callers.iter().any(|c| c.cleanup > 0);
    match (frame.purge.unwrap_or(0), regs, cleans) {
        (p, Some(conv), _) if p > 0 => (conv, Confidence::Confirmed),
        (p, None, _) if p > 0 => (Convention::Stdcall, Confidence::Confirmed),
        (_, Some(conv), _) => (conv, Confidence::Hypothesis),
        (_, None, true) => (Convention::Cdecl, Confidence::Confirmed),
        (_, None, false) => (Convention::Cdecl, Confidence::Hypothesis),
    }
}
