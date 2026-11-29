//! The proof rule of a `Confirmed` return over a whole image
//! (`Signature::ret_proof`, `vect_decomp::signature::ret_proof_violations`):
//! every function's record holds the rule, and every callee's or tail
//! target's fact it counts as proven is the `Confirmed` return the target
//! really has — looked up independently, by the call or jump address,
//! through the caller's `call_facts` and the target's own `signature`. On
//! x64 a reader counted as proven to read a width is checked against the
//! caller's SSA by a walk of its own: the call's `rax` must reach no value
//! nobody consumes (a copy into the next call's argument register).

use vect_db::queries::{Function, cfg, functions, vir_ssa};
use vect_db::{Database, ImageInput, call_facts, call_graph, signature, warm_closure};
use vect_decomp::Abi;
use vect_decomp::signature::{Confidence, ProofRole, Signature, ret_proof_violations};
use vect_ir::{Location, OpCode, Operand, SsaFunc, ValueId};

/// What [`check_image`] saw: the functions, the `Confirmed` returns, the
/// callee and tail facts cross-checked, and every breach of the rule.
#[derive(Default)]
pub struct ProofTally {
    pub functions: usize,
    pub confirmed: usize,
    pub callee_facts: usize,
    pub violations: Vec<String>,
}

/// [`ProofTally`] of every function of `img` (a `bits`-bit image).
pub fn check_image(db: &Database, img: ImageInput, bits: u8) -> ProofTally {
    let mut t = ProofTally::default();
    for &addr in functions(db, img) {
        let f = Function::new(db, addr);
        if cfg(db, img, f).is_empty() {
            continue;
        }
        t.functions += 1;
        let _ = warm_closure(db, img, addr);
        let sig: &Signature = &signature(db, img, f).value;
        if sig.ret.is_some_and(|r| r.confidence == Confidence::Confirmed) {
            t.confirmed += 1;
        }
        for v in ret_proof_violations(sig, bits) {
            t.violations.push(format!("{addr:#x}: {v}: {:?}", sig.ret));
        }
        if bits == 64 {
            for p in sig.ret_proof.iter().filter(|p| p.role == ProofRole::ReaderWidth && p.proven) {
                if p.at != 0 && reader_dead_end(db, img, addr, p.at) {
                    t.violations.push(format!(
                        "{addr:#x}: reader at {:#x} proven, its rax goes unconsumed",
                        p.at
                    ));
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

/// Whether the `rax` of the call at `at` (in a caller of `callee`) reaches,
/// through copies, the arithmetic whose low dword only its inputs' decide,
/// and φs, a value no operation or φ consumes — other than one in `rax`,
/// which the caller may return. An operation absorbing its operand (`or
/// rax, -1`, `and rax, 0`) reads nothing of it.
fn reader_dead_end(db: &Database, img: ImageInput, callee: u64, at: u64) -> bool {
    let rax = Abi::for_bits(64).ret_int;
    let callers = call_graph(db, img).callers.get(&callee).cloned().unwrap_or_default();
    for caller in callers {
        let Ok(ssa) = vir_ssa(db, img, Function::new(db, caller)) else { continue };
        let results = ssa.call_results();
        let Some(rs) = results.get(&at) else { continue };
        let start: Vec<ValueId> = rs
            .iter()
            .copied()
            .filter(|&v| ssa.values[v.index()].location == Location::Slot(rax))
            .collect();
        if start.is_empty() {
            continue;
        }
        return dead_end(ssa, start, rax);
    }
    false
}

fn dead_end(ssa: &SsaFunc, start: Vec<ValueId>, rax: vect_ir::Varnode) -> bool {
    let n = ssa.values.len();
    // Per value: the outputs of the passing operations and φs taking it, and
    // whether anything takes it at all.
    let mut next: Vec<Vec<ValueId>> = vec![Vec::new(); n];
    let mut used = vec![false; n];
    let passes = |code: OpCode| {
        matches!(
            code,
            OpCode::Copy
                | OpCode::IntAdd
                | OpCode::IntSub
                | OpCode::IntMult
                | OpCode::IntAnd
                | OpCode::IntOr
                | OpCode::IntXor
                | OpCode::IntNegate
                | OpCode::IntNot
                | OpCode::IntLeft
        )
    };
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        let absorbs = op.output.is_some_and(|o| {
            let size = ssa.values[o.index()].size;
            let mask = if size >= 8 { u64::MAX } else { (1u64 << (u32::from(size) * 8)) - 1 };
            op.inputs.iter().any(|i| match *i {
                Operand::Const { value, .. } => match op.code {
                    OpCode::IntOr => value & mask == mask,
                    OpCode::IntAnd | OpCode::IntMult => value & mask == 0,
                    _ => false,
                },
                Operand::Value(_) => false,
            })
        });
        for (i, input) in op.inputs.iter().enumerate() {
            if let Operand::Value(v) = *input {
                used[v.index()] = true;
                let count = i == 1 && matches!(op.code, OpCode::IntLeft);
                if passes(op.code) && !absorbs && !count {
                    next[v.index()].extend(op.output);
                }
            }
        }
    }
    for phi in ssa.blocks.iter().flat_map(|b| &b.phis) {
        for &(_, a) in &phi.args {
            used[a.index()] = true;
            next[a.index()].push(phi.output);
        }
    }
    let mut seen = vec![false; n];
    let mut work = start;
    while let Some(v) = work.pop() {
        if std::mem::replace(&mut seen[v.index()], true) {
            continue;
        }
        if !used[v.index()] && ssa.values[v.index()].location != Location::Slot(rax) {
            return true;
        }
        work.extend(next[v.index()].iter().copied());
    }
    false
}
