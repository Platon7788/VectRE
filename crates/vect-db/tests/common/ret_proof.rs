//! The proof rule of a `Confirmed` return over a whole image
//! (`Signature::ret_proof`, `vect_decomp::signature::ret_proof_violations`):
//! every function's record holds the rule, and every fact it counts as
//! proven is recomputed here by an analysis of its own, not copied from
//! the decision's flags:
//!
//! - a callee's or tail target's fact: the `Confirmed` return the target
//!   really has, looked up by the call or jump address through the caller's
//!   `call_facts` and the target's own `signature`;
//! - x64: what the readers take of `rax`, by a forward walk over each
//!   caller's SSA and a walk up the callers handing the value on
//!   ([`super::ret_oracle_x64`]) — a `Confirmed` integer needs a reader
//!   taking all of `rax` (then eight bytes), or every reader seen to take
//!   the low dword alone, none unseen, no caller refused or without a site,
//!   no forwarder nobody calls (then four bytes at most); each reader fact
//!   at a call site agrees with that site's take;
//! - x86: an own `EdxNotOwn` fact — an exit's `edx` written by the
//!   function that depends on nothing that may be the caller's `edx`, or a
//!   tail through a register, a call through an import or a register
//!   ([`super::ret_oracle_x86`]);
//! - both, by execution ([`super::ret_dyn`], a principle neither static
//!   rule shares): the x86 `edx` at an own fact does not change with any
//!   class of caller input, and no caller of an x64 `Confirmed` integer of
//!   four bytes or less reacts to `rax[63:32]`.

use super::ret_dyn::{Dyn, dword_dyn, own_edx_dyn};
use super::ret_oracle_x64::{SiteCache, Take, Width, width};
use super::ret_oracle_x86::own_edx_fact;
use vect_db::queries::{Function, cfg, functions};
use vect_db::{Database, ImageInput, call_facts, call_graph, signature, warm_closure};
use vect_decomp::ValueKind;
use vect_decomp::signature::{Confidence, ProofRole, Signature, ret_proof_violations};

/// What [`check_image`] saw: the functions, the `Confirmed` returns, the
/// facts cross-checked, and every breach of the rule.
#[derive(Default)]
pub struct ProofTally {
    pub functions: usize,
    pub confirmed: usize,
    pub callee_facts: usize,
    /// x64 widths and x86 own `edx` facts recomputed by the oracles.
    pub oracle_checks: usize,
    /// Pairs of runs the dynamic oracle compared.
    pub dynamic_pairs: usize,
    /// Pairs, sites and callers the dynamic oracle could give no verdict
    /// (`ret_dyn::Dyn::no_verdict`).
    pub dynamic_no_verdict: usize,
    /// Facts the dynamic oracle checks (x64 dword widths, x86 own `edx`
    /// writes not at a call or jump).
    pub dynamic_facts: usize,
    /// Of those, the ones with no pair compared: what the dynamic line
    /// leaves to the static one alone.
    pub uncovered: Vec<String>,
    pub violations: Vec<String>,
}

impl ProofTally {
    /// The share of [`dynamic_facts`](Self::dynamic_facts) with a pair
    /// compared (1 without any).
    pub fn coverage(&self) -> f64 {
        if self.dynamic_facts == 0 {
            1.0
        } else {
            (self.dynamic_facts - self.uncovered.len()) as f64 / self.dynamic_facts as f64
        }
    }

    fn dynamic(&mut self, what: String, d: Dyn) {
        self.dynamic_facts += 1;
        self.dynamic_pairs += d.compared;
        self.dynamic_no_verdict += d.no_verdict;
        if d.compared == 0 {
            self.uncovered.push(format!("{what} ({} without a verdict)", d.no_verdict));
        }
    }
}

/// [`ProofTally`] of every function of `img` (a `bits`-bit image).
pub fn check_image(db: &Database, img: ImageInput, bits: u8) -> ProofTally {
    let mut t = ProofTally::default();
    let mut sites = SiteCache::default();
    for &addr in functions(db, img) {
        let f = Function::new(db, addr);
        if cfg(db, img, f).is_empty() {
            continue;
        }
        t.functions += 1;
        let _ = warm_closure(db, img, addr);
        let sig: &Signature = &signature(db, img, f).value;
        let confirmed = sig.ret.filter(|r| r.confidence == Confidence::Confirmed);
        if confirmed.is_some() {
            t.confirmed += 1;
        }
        for v in ret_proof_violations(sig, bits) {
            t.violations.push(format!("{addr:#x}: {v}: {:?}", sig.ret));
        }
        let thunk =
            sig.ret_proof.iter().any(|p| matches!(p.role, ProofRole::Thunk | ProofRole::Declared));
        if let Some(r) = confirmed.filter(|r| r.kind == ValueKind::Int && !thunk) {
            if bits == 64 {
                t.oracle_checks += 1;
                check_x64(db, img, addr, sig, r.size, &mut sites, &mut t.violations);
                if r.size <= 4 {
                    match dword_dyn(db, img, addr) {
                        Ok(d) => t.dynamic(format!("{addr:#x}: Int:{}", r.size), d),
                        Err(why) => t.violations.push(format!("{addr:#x}: dynamic: {why}")),
                    }
                }
            } else if r.size > 4 {
                for p in sig
                    .ret_proof
                    .iter()
                    .filter(|p| p.role == ProofRole::EdxNotOwn && p.proven && !p.callee)
                {
                    t.oracle_checks += 1;
                    if let Err(why) = own_edx_fact(db, img, addr, p.at) {
                        t.violations
                            .push(format!("{addr:#x}: own EdxNotOwn at {:#x}: {why}", p.at));
                    }
                    match own_edx_dyn(db, img, addr, p.at) {
                        // At a call: the static oracle's alone.
                        Ok(d) if d == Dyn::default() => {}
                        Ok(d) => t.dynamic(format!("{addr:#x}: own edx at {:#x}", p.at), d),
                        Err(why) => t.violations.push(format!(
                            "{addr:#x}: own EdxNotOwn at {:#x}: dynamic: {why}",
                            p.at
                        )),
                    }
                }
            }
        }
        let facts = call_facts(db, img, f);
        let targets = facts.calls.as_ref().map(Vec::as_slice).unwrap_or(&[]).iter();
        for p in sig.ret_proof.iter().filter(|p| p.callee) {
            t.callee_facts += 1;
            let Some(&(_, target)) =
                targets.clone().chain(&facts.tails).find(|(at, _)| *at == p.at)
            else {
                t.violations.push(format!("{addr:#x}: {:?} at {:#x}: no such call", p.role, p.at));
                continue;
            };
            let real = signature(db, img, Function::new(db, target)).value.ret;
            let sure = real.is_some_and(|r| r.confidence == Confidence::Confirmed);
            if p.proven && !sure {
                t.violations.push(format!(
                    "{addr:#x}: {:?} at {:#x} counted proven, target {target:#x} is {real:?}",
                    p.role, p.at
                ));
            }
        }
    }
    t
}

/// x64: a `Confirmed` integer of `size` bytes of `f` against the readers'
/// take recomputed ([`width`]), and each reader fact at a call site against
/// that site's take.
fn check_x64(
    db: &Database,
    img: ImageInput,
    f: u64,
    sig: &Signature,
    size: u16,
    sites: &mut SiteCache,
    out: &mut Vec<String>,
) {
    match width(db, img, f, sites) {
        Width::Full if size == 8 => {}
        Width::Low if size <= 4 => {}
        w => out.push(format!("{f:#x}: x64 Int:{size} Confirmed, the readers take {w:?}")),
    }
    let callers = call_graph(db, img).callers.get(&f).cloned().unwrap_or_default();
    for p in sig.ret_proof.iter().filter(|p| p.proven && p.at != 0) {
        let want = match p.role {
            ProofRole::ReaderFull => Take::Full,
            ProofRole::ReaderWidth => Take::Low,
            _ => continue,
        };
        let seen = callers.iter().find_map(|&c| {
            sites.sites(db, img, c, f)?.into_iter().find(|&(at, _)| at == p.at).map(|(_, v)| v)
        });
        match seen {
            Some(v) if v.read && v.take == want => {}
            v => out.push(format!("{f:#x}: {:?} at {:#x} proven, the site is {v:?}", p.role, p.at)),
        }
    }
}
