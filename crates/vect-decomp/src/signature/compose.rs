//! Полная сводка функции (CS-2, дизайн CS §3.2): локальная сводка ⊕ сводки
//! вызываемых.
//!
//! [`compose()`] — один шаг: «что известно про функцию при таких
//! вызываемых». Цикл по графу вызовов (рекурсия — неподвижная точка salsa по
//! компоненте сильной связности) заводит `vect_db::summary`; здесь его нет.
//!
//! # Правила
//!
//! Регистр, испорченный самой функцией (`WriteBy::Own`) или при невидимом
//! выходе (`WriteBy::Unknown`), — испорчен. Остальные решают точки
//! [`RegDeps::sites`]:
//!
//! - точка известного вызываемого, который не возвращает (`noreturn`), не
//!   решает ничего: путь сквозь неё к выходу не ведёт (CS-3);
//! - вызываемый в какой-то точке регистр пишет → испорчен вызовом;
//!   известный вызываемый — по своей сводке, неизвестный (косвенный вызов,
//!   цель вне функций, бюджет) — по ABI: волатильный пишет;
//! - иначе своя запись стоит за вызовом ([`RegDeps::own_behind`]) →
//!   испорчен самой функцией;
//! - иначе сохранён: [`Proof::Proven`], если каждая точка — известный
//!   вызываемый, доказанно его сохраняющий (или голова цикла), иначе
//!   [`Proof::AssumedCallee`].
//!
//! Входы — локальные плюс то, что функция передаёт вызываемым во входы
//! ([`LocalSummary::passes`]).
//!
//! A return slot is **ignored** ([`Summary::ignores`]) when the function
//! reads none of its incoming value ([`RetDeps::read`]) and every site the
//! value may reach ([`RetDeps::sites`]: directly, or behind a callee not
//! defining the slot) is a callee that defines the slot (its `outputs`; or
//! never returns), or one that ignores it whose result the function does
//! not read ([`RetSite::used`]). It is an **output** ([`Summary::outputs`])
//! when, besides, no `Return` hands the incoming value back
//! ([`RetDeps::kept`]) and no such site's result reaches one
//! ([`RetSite::exits`]) unless its callee defines the slot. An unknown
//! callee (an indirect call or jump, a target not found, a budget) may read
//! or keep it: neither. Overflowed sites prove neither.
//!
//! Решётка: `may_write` и `inputs` растут, `preserved`, `outputs` и
//! `ignores` убывают вместе с тем, как растут `may_write` вызываемых и
//! убывают их `outputs` и `ignores`, — шаг монотонен, неподвижная точка от
//! оптимистичной головы ([`Callee::Optimistic`]) существует и единственна в
//! пределах решётки.

use super::summary::{
    Kept, KeptHow, LocalSummary, Proof, RetDeps, WriteBy, Written, summary_registers,
};
use super::*;

/// Полная сводка функции.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Summary {
    /// Регистры, чьё входное значение может читаться — функцией или её
    /// вызываемыми, в порядке [`summary_registers`].
    pub inputs: Vec<Varnode>,
    /// Смещения прочитанных стековых входов самой функции.
    pub stack_inputs: Vec<i64>,
    pub may_write: Vec<Written>,
    pub preserved: Vec<Kept>,
    /// Return slots whose value at every exit is no incoming value of the
    /// slot: neither the function nor anything it reaches reads that value,
    /// and nothing hands it back (module doc). Implies
    /// [`ignores`](Self::ignores).
    pub outputs: Vec<Varnode>,
    /// Return slots whose incoming value neither the function nor anything
    /// it reaches reads (it may hand it back unchanged).
    pub ignores: Vec<Varnode>,
    pub purge: u32,
    pub noreturn: bool,
    /// Входы, которые функция только спасает в свой домашний слот
    /// ([`LocalSummary::spilled`]) и не передаёт читающему вызываемому:
    /// вызывающему они параметром не переносятся.
    pub spilled: Vec<Varnode>,
}

impl Summary {
    /// Сводка, о которой ничего не известно — то же, что локальная при
    /// неизвестных вызываемых: [`compose()`] со всеми [`Callee::Unknown`].
    pub fn unknown(local: &LocalSummary, abi: &Abi) -> Summary {
        compose(local, abi, |_| Callee::Unknown)
    }

    /// Сохраняет ли регистр (и как доказано).
    pub fn keeps(&self, reg: Varnode) -> Option<Kept> {
        self.preserved.iter().copied().find(|k| k.reg == reg)
    }

    /// Может ли испортить регистр.
    pub fn writes(&self, reg: Varnode) -> bool {
        self.may_write.iter().any(|w| w.reg == reg)
    }
}

/// Что известно о вызываемом в точке.
#[derive(Clone, Copy, Debug)]
pub enum Callee<'a> {
    /// Его полная сводка (или значение текущей итерации цикла).
    Known(&'a Summary),
    /// Неизвестен — ABI.
    Unknown,
    /// Голова цикла до первой итерации: «не пишет ничего, определяет все
    /// выходы, входов нет».
    Optimistic,
}

/// Полная сводка из локальной и вызываемых — см. модуль. `callee(at)` —
/// вызываемый в точке вызова или хвоста `at` (адрес из
/// [`LocalSummary::calls`], [`RegDeps::sites`], [`LocalSummary::passes`]).
pub fn compose<'a>(local: &LocalSummary, abi: &Abi, callee: impl Fn(u64) -> Callee<'a>) -> Summary {
    let universe = summary_registers(abi);
    let mut inputs: Vec<Varnode> = local.inputs.clone();
    // Входы, которые читает вызываемый: спасённый в домашний слот и переданный
    // дальше — уже настоящий вход.
    let mut passed: Vec<Varnode> = Vec::new();
    for pass in &local.passes {
        let Callee::Known(c) = callee(pass.at) else { continue };
        for &(slot, from) in &pass.regs {
            if !c.inputs.contains(&slot) || c.spilled.contains(&slot) {
                continue;
            }
            for (i, &r) in universe.iter().enumerate() {
                if from & (1 << i) != 0 {
                    passed.push(r);
                    if !inputs.contains(&r) {
                        inputs.push(r);
                    }
                }
            }
        }
    }
    let mut s = Summary {
        inputs: universe.iter().copied().filter(|r| inputs.contains(r)).collect(),
        stack_inputs: local.stack_inputs.clone(),
        may_write: Vec::new(),
        preserved: Vec::new(),
        outputs: Vec::new(),
        ignores: Vec::new(),
        purge: local.purge,
        noreturn: local.noreturn,
        spilled: local.spilled.iter().copied().filter(|r| !passed.contains(r)).collect(),
    };
    for &r in &universe {
        if let Some(w) = local.may_write.iter().find(|w| w.reg == r)
            && matches!(w.by, WriteBy::Own | WriteBy::Unknown)
        {
            s.may_write.push(*w);
            continue;
        }
        let Some(d) = local.deps_of(r).filter(|d| !d.overflow) else {
            // Переполнение (или сводка без зависимостей) — как CS-1.
            if let Some(w) = local.may_write.iter().find(|w| w.reg == r) {
                s.may_write.push(*w);
            } else if let Some(k) = local.keeps(r) {
                s.preserved.push(k);
            }
            continue;
        };
        let mut proven = true;
        let mut written = false;
        for &at in &d.sites {
            match callee(at) {
                // Не возвращает (CS-3): путь сквозь него к выходу не ведёт —
                // регистр он ни портит, ни сохраняет (`__security_check_cookie`
                // хвостом уходит в `__report_gsfailure`).
                Callee::Known(c) if c.noreturn => {}
                Callee::Known(c) => {
                    if c.writes(r) {
                        written = true;
                    } else if c.keeps(r).is_none_or(|k| k.proof != Proof::Proven) {
                        proven = false;
                    }
                }
                Callee::Unknown => {
                    if abi.is_nonvolatile(r) {
                        proven = false;
                    } else {
                        written = true;
                    }
                }
                Callee::Optimistic => {}
            }
        }
        if written {
            s.may_write.push(Written { reg: r, by: WriteBy::Call });
        } else if d.own_behind {
            s.may_write.push(Written { reg: r, by: WriteBy::Own });
        } else {
            let how = if d.restored { KeptHow::Restored } else { KeptHow::Untouched };
            let proof = if proven { Proof::Proven } else { Proof::AssumedCallee };
            s.preserved.push(Kept { reg: r, how, proof });
        }
    }
    for d in &local.ret_deps {
        let (ignores, output) = ret_slot(d, &callee);
        if ignores {
            s.ignores.push(d.reg);
        }
        if output {
            s.outputs.push(d.reg);
        }
    }
    s
}

/// Whether the return slot of `d` is ignored and whether it is an output
/// (module doc), by the callees of its sites.
fn ret_slot<'a>(d: &RetDeps, callee: &impl Fn(u64) -> Callee<'a>) -> (bool, bool) {
    let r = d.reg;
    if d.read || d.overflow {
        return (false, false);
    }
    // The callee defines the slot: what reached it is gone.
    let defines = |at: u64| match callee(at) {
        Callee::Known(c) => c.noreturn || c.outputs.contains(&r),
        Callee::Optimistic => true,
        Callee::Unknown => false,
    };
    // The sites the incoming value may reach: directly, or behind a site
    // whose callee does not define the slot — to a fixpoint.
    let mut live: Vec<bool> = d.sites.iter().map(|s| s.from_entry).collect();
    loop {
        let mut grew = false;
        for (k, s) in d.sites.iter().enumerate() {
            if !live[k]
                && s.via.iter().any(|v| {
                    d.sites.iter().position(|x| x.at == *v).is_some_and(|j| live[j]) && !defines(*v)
                })
            {
                live[k] = true;
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    let (mut ignores, mut output) = (true, !d.kept);
    for (s, _) in d.sites.iter().zip(&live).filter(|&(_, &l)| l) {
        if defines(s.at) {
            continue;
        }
        let ignored = match callee(s.at) {
            Callee::Known(c) => c.ignores.contains(&r),
            Callee::Optimistic => true,
            Callee::Unknown => false,
        };
        if !ignored || s.used {
            ignores = false;
        }
        if s.exits {
            output = false;
        }
    }
    (ignores, ignores && output)
}
