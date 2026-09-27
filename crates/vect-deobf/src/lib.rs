//! Деобфускация VIR-High: MBA, opaque, unflatten, VM корпуса.
//!
//! Salsa нет, rayon нет, базу не видит. [`deobf`] зовётся из `high()` после
//! `simplify`. Порядок внутри: MBA → opaque → jump-table/indirect → unflatten → vm.

#![forbid(unsafe_code)]

mod high_util;
mod indirect;
mod mba;
mod opaque;
mod unflatten;
mod validate;
mod vm;

use vect_analysis::CodeSource;
use vect_decomp::{CalleeReads, Diagnostic, DiagnosticKind, Exhausted, HighFunc, Meter};
use vect_ir::SsaFunc;

/// Пробить обфускацию в `high`. MBA — пакет именованных тождеств; opaque —
/// алгебра по модулю 2; косвенный вызов по таблице — прямые `Call`;
/// CFF — сшивка `state = const` без диспетчера; VM корпуса — конкретный
/// прогон байткода в выражение.
/// Исчерпание [`Meter`] останавливает следующие шаги, уже сделанное не
/// откатывается.
///
/// Без сверки переписи CFF/VM исполнением — разрядность образа тут не
/// известна; сверяет [`run`].
#[doc(hidden)]
pub fn deobf(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    meter: &mut Meter,
) -> Vec<Diagnostic> {
    deobf_with(high, ssa, code, None, meter)
}

/// [`deobf`]; с `check = Some(bits)` перепись CFF/VM принимается, только
/// если High до и после сходятся под `eval_high` на выборке входов и на
/// переборе всех состояний диспетчера (DEOBF-3, [`validate`]), иначе откат
/// и «suspected».
fn deobf_with(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    check: Option<validate::Check>,
    meter: &mut Meter,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    if let Some(e) = meter.exhausted() {
        // Бюджет кончился до начала — сказать об этом, а не молчать.
        diags.push(budget_diag(high, e));
        return diags;
    }
    if let Err(e) = mba::apply(high, meter) {
        diags.push(budget_diag(high, e));
        return diags;
    }
    match opaque::apply(high, meter) {
        Ok(ds) => diags.extend(ds),
        Err(e) => {
            diags.push(budget_diag(high, e));
            return diags;
        }
    }
    if let Some(e) = meter.exhausted() {
        diags.push(budget_diag(high, e));
        return diags;
    }
    match indirect::apply(high, code, meter) {
        Ok(ds) => diags.extend(ds),
        Err(e) => {
            diags.push(budget_diag(high, e));
            return diags;
        }
    }
    if let Some(e) = meter.exhausted() {
        diags.push(budget_diag(high, e));
        return diags;
    }
    match unflatten::apply(high, ssa, code, check, meter) {
        Ok(ds) => diags.extend(ds),
        Err(e) => {
            diags.push(budget_diag(high, e));
            return diags;
        }
    }
    if let Some(e) = meter.exhausted() {
        diags.push(budget_diag(high, e));
        return diags;
    }
    match vm::apply(high, ssa, code, check, meter) {
        Ok(ds) => diags.extend(ds),
        Err(e) => diags.push(budget_diag(high, e)),
    }
    diags
}

/// Итог [`run`]: диагностики и `done` — ручается ли деобфускатор за
/// результат целиком.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeobfOutcome {
    pub diagnostics: Vec<Diagnostic>,
    /// `false`, если бюджет кончился (следующие проходы не шли) или
    /// диспетчер CFF/VM опознан, но не доказан и оставлен как есть.
    pub done: bool,
}

/// [`deobf`] с явным `done`: исчерпание бюджета и «подозрение без
/// доказательства» — неполный ответ, а не молчание (DEC-11, DEOBF-3).
/// `meter` — собственный счётчик деобфускатора: делить его с `simplify`
/// нельзя, e-graph исчерпывает общий бюджет, и деобфускация тихо не шла.
/// `bits` — разрядность образа (32/64): по ней машина сверки переписи
/// CFF/VM (DEOBF-3) моделирует вызовы и регистр возврата.
pub fn run(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    bits: u32,
    meter: &mut Meter,
) -> DeobfOutcome {
    run_with_callees(high, ssa, code, bits, &|_| None, meter)
}

/// [`run`], которому известны входы вызываемых функций: `callee(target)` —
/// регистры и слоты стека, которые функция `target` читает до записи
/// ([`CalleeReads`], из её SSA и кадра). Сверка переписи сравнивает у
/// вызова только их, а не все аргументы выведенной (бывает — слишком
/// широкой) сигнатуры. `None` — входы неизвестны, сравниваются все
/// аргументы.
pub fn run_with_callees(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    bits: u32,
    callee: &dyn Fn(u64) -> Option<CalleeReads>,
    meter: &mut Meter,
) -> DeobfOutcome {
    let check = validate::Check { bits, callee };
    let diagnostics = deobf_with(high, ssa, code, Some(check), meter);
    let done = !diagnostics.iter().any(|d| {
        d.kind == DiagnosticKind::BudgetExhausted
            || (matches!(d.kind, DiagnosticKind::Flattening | DiagnosticKind::VmDispatcher)
                && d.message.contains(SUSPECTED))
    });
    DeobfOutcome { diagnostics, done }
}

/// Слово в сообщении диагностики «опознано, но не доказано».
pub(crate) const SUSPECTED: &str = "suspected";

/// Хвост «recovered» без сверки исполнением: [`deobf`] разрядности образа не
/// знает, и перепись CFF/VM стоит только на доказательстве таблицы.
pub(crate) const UNCHECKED: &str = "not checked by execution: image bitness unknown";

/// Ложное `mba-add-andor`: `(x&y)+(x|y) → x`. Оракул 2′ обязан разойтись.
#[doc(hidden)]
pub fn deobf_wrong_mba(high: &mut HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    mba::apply_wrong(high, meter)
}

fn budget_diag(high: &HighFunc, e: Exhausted) -> Diagnostic {
    Diagnostic {
        kind: DiagnosticKind::BudgetExhausted,
        addr: entry_addr(high),
        message: e.to_string(),
    }
}

fn entry_addr(high: &HighFunc) -> u64 {
    let Some(entry) = high.entry else {
        return 0;
    };
    high.blocks.iter().find(|b| b.id == entry).map_or(0, |b| b.start)
}
