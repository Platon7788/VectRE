//! Деобфускация VIR-High: MBA, opaque, unflatten, VM корпуса.
//!
//! Salsa нет, rayon нет, базу не видит. [`deobf`] зовётся из `high()` после
//! `simplify`. Порядок внутри: MBA → opaque → jump-table/indirect → unflatten → vm.

#![forbid(unsafe_code)]

mod indirect;
mod mba;
mod opaque;
mod unflatten;
mod vm;

use vect_analysis::CodeSource;
use vect_decomp::{Diagnostic, DiagnosticKind, Exhausted, HighFunc, Meter};
use vect_ir::SsaFunc;

/// Пробить обфускацию в `high`. MBA — пакет именованных тождеств; opaque —
/// алгебра по модулю 2; косвенный вызов по таблице — прямые `Call`;
/// CFF — сшивка `state = const` без диспетчера; VM корпуса — конкретный
/// прогон байткода в выражение.
/// Исчерпание [`Meter`] останавливает следующие шаги, уже сделанное не
/// откатывается.
pub fn deobf(
    high: &mut HighFunc,
    ssa: &SsaFunc,
    code: Option<&dyn CodeSource>,
    meter: &mut Meter,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    if meter.exhausted().is_some() {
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
    if meter.exhausted().is_some() {
        return diags;
    }
    match indirect::apply(high, code, meter) {
        Ok(ds) => diags.extend(ds),
        Err(e) => {
            diags.push(budget_diag(high, e));
            return diags;
        }
    }
    if meter.exhausted().is_some() {
        return diags;
    }
    match unflatten::apply(high, ssa, code, meter) {
        Ok(ds) => diags.extend(ds),
        Err(e) => {
            diags.push(budget_diag(high, e));
            return diags;
        }
    }
    if meter.exhausted().is_some() {
        return diags;
    }
    match vm::apply(high, ssa, code, meter) {
        Ok(ds) => diags.extend(ds),
        Err(e) => diags.push(budget_diag(high, e)),
    }
    diags
}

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
