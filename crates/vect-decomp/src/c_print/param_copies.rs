//! A copy of a parameter that never changes is the parameter.
//!
//! `push esi; mov esi, [ebp+8]` / `mov edi, ecx` keep parameters in
//! callee-saved registers, and out-of-SSA materializes those registers as
//! locals: `v22 = a1; v39 = a0;` and then only `v22`, `v39` in the body.
//! When the local is assigned exactly once, in the entry block before any
//! read of it, from a parameter that is never assigned itself, every read of
//! the local reads the parameter's value — the local is the parameter: it
//! prints under the parameter's name and its copy is neither declared nor
//! assigned (`*(uint32_t *)(a1 + 88)`, `return a0;`).
use super::frame_use::{Escaped, may_point_into_frame, single_defs};
use super::*;

/// After out-of-SSA, once the frame binds parameter slots: each local that
/// is a parameter, with the parameter's C name and index.
pub(in crate::c_print) fn find(
    p: &Printer,
    high: &HighFunc,
    st: &Structured,
    returns: &rustc_hash::FxHashMap<BlockId, VarId>,
    prologue: &[Stmt],
    sig: &Signature,
) -> Vec<(VarId, String, usize)> {
    let abi = &p.abi;
    let mut out = Vec::new();
    let Some(entry) = high.entry.and_then(|id| high.blocks.iter().position(|b| b.id == id)) else {
        return out;
    };
    let Some((_, defs)) = return_bits::store_slice::uses(high, st, returns, prologue) else {
        return out;
    };
    let untouched = untouched_arg_slots(high, prologue, abi, sig, &p.frame.escaped);
    for (si, s) in high.blocks[entry].stmts.iter().enumerate() {
        let Stmt::Assign { dst, src, .. } = s else { continue };
        let var = &high.vars[dst.index()];
        let local = matches!(var.origin, VarOrigin::Scratch | VarOrigin::LiveOut { .. });
        if !local || defs.get(dst) != Some(&1) {
            continue;
        }
        let (name, index) = match parameter_of(high, *src, abi) {
            Some(Source::Var(param)) if !defs.contains_key(&param) => {
                let VarOrigin::Param { index } = high.vars[param.index()].origin else { continue };
                (var_c_name(&high.vars[param.index()]), index)
            }
            Some(Source::Slot(off)) if untouched(off) => match p.frame.params.get(&off) {
                Some(&index) => (format!("a{index}"), index),
                None => continue,
            },
            _ => continue,
        };
        // The alias is the parameter as C declares it: the copy, the local
        // and the declaration are one width (`v = (uint32_t)a0` of a 64-bit
        // `a0` is its low half, not `a0`).
        let Some(declared) = sig.params.iter().find(|q| q.index == index).map(|q| q.size) else {
            continue;
        };
        if expr_size(high, *src) != declared || hint_size(&var.hint) != declared {
            continue;
        }
        // No read of the local earlier in the entry block (nor in the
        // prologue): the copy then precedes every read.
        let earlier = high.blocks[entry].stmts[..si].iter().chain(prologue);
        if earlier.into_iter().any(|s| stmt_reads(high, s, *dst)) {
            continue;
        }
        out.push((*dst, name, index));
    }
    out
}

/// Where a copy's value comes from.
enum Source {
    /// A register parameter's entry value.
    Var(VarId),
    /// A stack argument slot (frame offset above the return address).
    Slot(i64),
}

/// The parameter a copy source names: the parameter itself, a read of its
/// stack argument slot, or its low bytes (`SubPiece(a, 0)`, an extension or
/// a `Copy` of it).
fn parameter_of(high: &HighFunc, src: ExprId, abi: &Abi) -> Option<Source> {
    let mut e = src;
    for _ in 0..3 {
        match *high.expr(e) {
            ExprKind::Var(v) => {
                return matches!(high.vars[v.index()].origin, VarOrigin::Param { .. })
                    .then_some(Source::Var(v));
            }
            ExprKind::Load { addr, class, .. } => {
                let off = frame_slot(high, addr, class, abi)?;
                return (off >= i64::from(abi.ptr)).then_some(Source::Slot(off));
            }
            // An extension changes the value: no alias through it.
            ExprKind::Op { code: OpCode::Copy, ref args, .. } if args.len() == 1 => e = args[0],
            ExprKind::Op { code: OpCode::SubPiece, ref args, .. }
                if args.len() == 2
                    && matches!(high.expr(args[1]), ExprKind::Const { value: 0, .. }) =>
            {
                e = args[0];
            }
            _ => return None,
        }
    }
    None
}

/// Whether the stack argument slot at a frame offset keeps its entry value:
/// no store anywhere reaches it — a store to a known slot overlapping it, or
/// one to a computed frame address (`[rsp+rax*8+8]`, a `cmov`-selected
/// `&a`: [`may_point_into_frame`]), which could reach any slot — and no
/// escaped frame address reaches it ([`Escaped::reaches`]: the
/// frame-use analysis' escape set, however the address leaves — a call
/// argument, a store to memory, a `cmov` select — whose object the slot lies
/// in, or one with no proven offset), over the parameter's bytes at that
/// slot (its declared size, at least a word). A Win64 register parameter's entry
/// value spilled whole into its own home slot keeps that slot's meaning
/// (`mov [rsp+8], rcx`) — unless the body reassigns that parameter, so the
/// spilled value may be another.
pub(super) fn untouched_arg_slots(
    high: &HighFunc,
    prologue: &[Stmt],
    abi: &Abi,
    sig: &Signature,
    escaped: &Escaped,
) -> impl Fn(i64) -> bool + use<> {
    let ptr = i64::from(abi.ptr);
    let mut stored: Vec<(i64, i64)> = Vec::new();
    let mut computed = false;
    // A parameter the body reassigns may hold another value when spilled.
    let mut reassigned = HashSet::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        match s {
            Stmt::Assign { dst, src, .. } if !matches!(high.expr(*src), ExprKind::Var(v) if v == dst) =>
            {
                reassigned.insert(*dst);
            }
            Stmt::Call { ret: Some(dst), .. } => {
                reassigned.insert(*dst);
            }
            _ => {}
        }
    }
    let own_spill = |off: i64, val: ExprId, size: u16| {
        let ExprKind::Var(v) = *high.expr(val) else { return false };
        let VarOrigin::Param { index } = high.vars[v.index()].origin else { return false };
        !reassigned.contains(&v)
            && size == abi.ptr
            && super::frame_slots::param_index_at(off, abi, sig) == Some(index)
            && sig
                .params
                .iter()
                .any(|q| q.index == index && matches!(q.loc, crate::signature::ParamLoc::Reg(_)))
    };
    let defs = single_defs(high, prologue);
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        let Stmt::Store { addr, size, class, val, .. } = s else { continue };
        match frame_slot(high, *addr, *class, abi) {
            Some(off) if own_spill(off, *val, *size) => {}
            Some(off) => stored.push((off, off + i64::from(*size))),
            None if may_point_into_frame(high, abi, &defs, *addr) => computed = true,
            None => {}
        }
    }
    // The bytes of the parameter at each slot: its declared size (an x86
    // `double` or `int64_t` takes two words), at least a word.
    let sizes: HashMap<i64, i64> = sig
        .params
        .iter()
        .filter_map(|q| {
            let off = match q.loc {
                crate::signature::ParamLoc::Stack { offset } => offset,
                crate::signature::ParamLoc::Reg(_) => (8..40)
                    .step_by(8)
                    .find(|&o| super::frame_slots::param_index_at(o, abi, sig) == Some(q.index))?,
            };
            Some((off, i64::from(q.size).max(ptr)))
        })
        .collect();
    let escaped = escaped.clone();
    move |off: i64| {
        let size = sizes.get(&off).copied().unwrap_or(ptr);
        !computed
            && !escaped.reaches(off, size)
            && !stored.iter().any(|&(lo, hi)| lo < off + size && off < hi)
    }
}

fn stmt_reads(high: &HighFunc, s: &Stmt, v: VarId) -> bool {
    let roots: Vec<ExprId> = match s {
        Stmt::Assign { src, .. } => vec![*src],
        Stmt::Store { addr, val, .. } => vec![*addr, *val],
        Stmt::Call { target, args, .. } => {
            let mut r = args.clone();
            if let CallTarget::Indirect(e) = target {
                r.push(*e);
            }
            r
        }
        Stmt::Branch { cond, .. } => cond.iter().copied().collect(),
        Stmt::Return { val, .. } => val.iter().copied().collect(),
        Stmt::JumpInd { target, .. } => vec![*target],
    };
    let mut stack = roots;
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() > 1 << 12 || !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(x) if *x == v => return true,
            ExprKind::Var(_) | ExprKind::Const { .. } => {}
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
        }
    }
    false
}

fn hint_size(hint: &TypeHint) -> u16 {
    match *hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::high::HighBlock;
    use crate::signature::{Confidence, Param, ParamLoc};

    /// Win64 `[rsp+8] = a0` keeps the home slot `a0`'s entry value only
    /// while `a0` is never reassigned (`a0 = 7` or a call result into it).
    #[test]
    fn a_spill_of_a_reassigned_register_parameter_touches_its_home_slot() {
        let abi = Abi::for_bits(64);
        let mut sig = Signature::bottom(&abi);
        sig.convention = crate::Convention::Win64;
        sig.params.push(Param {
            index: 0,
            loc: ParamLoc::Reg(crate::abi::RCX),
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        });
        for redefine in ["none", "assign", "call", "self"] {
            let mut h = HighFunc::empty();
            let hint = TypeHint::Pointer { size: 8 };
            let a0 = h.intern_var("a0".into(), hint, VarOrigin::Param { index: 0 });
            let param = h.intern(ExprKind::Var(a0));
            let slot = h.intern(ExprKind::Const { value: 0, size: 8 });
            let class = AliasClass::Frame { offset: 8 };
            let mut stmts =
                vec![Stmt::Store { addr: slot, val: param, size: 8, class, addr_insn: 0 }];
            match redefine {
                "assign" => {
                    let seven = h.intern(ExprKind::Const { value: 7, size: 8 });
                    stmts.push(Stmt::Assign { dst: a0, src: seven, addr: 1 });
                }
                "call" => stmts.push(Stmt::Call {
                    target: CallTarget::Direct(0x2000),
                    args: vec![],
                    ret: Some(a0),
                    addr: 1,
                }),
                "self" => stmts.push(Stmt::Assign { dst: a0, src: param, addr: 1 }),
                _ => {}
            }
            let id = vect_ir::CfgBuilder::new(0).add_block(0, 8);
            h.entry = Some(id);
            h.blocks.push(HighBlock { id, start: 0, end: 8, succs: vec![], preds: vec![], stmts });
            let untouched = untouched_arg_slots(&h, &[], &abi, &sig, &Escaped::default());
            assert_eq!(untouched(8), matches!(redefine, "none" | "self"), "{redefine}");
        }
    }

    /// x86 stack parameters `a0` (`double`, slot `[4, 12)`) and `a1` (`[12,
    /// 16)`), no store at all: a slot keeps its entry value unless an
    /// escape reaches its bytes — any slot for an escape with no proven
    /// offset, the parameter's whole declared size for an escaped object.
    #[test]
    fn an_escape_reaching_a_parameter_slot_touches_it() {
        use super::super::memory::Top;
        let abi = Abi::for_bits(32);
        let mut sig = Signature::bottom(&abi);
        for (index, offset, size) in [(0, 4, 8), (1, 12, 4)] {
            sig.params.push(Param {
                index,
                loc: ParamLoc::Stack { offset },
                kind: ValueKind::Int,
                size,
                confidence: Confidence::Confirmed,
            });
        }
        let h = HighFunc::empty();
        let check =
            |escaped: Escaped, slot: i64| untouched_arg_slots(&h, &[], &abi, &sig, &escaped)(slot);
        assert!(check(Escaped::default(), 4));
        assert!(!check(Escaped { wild: true, ..Escaped::default() }, 12));
        let object = |k: i64, top: Top| Escaped { objects: [(k, top)].into(), wild: false };
        assert!(!check(object(12, Top::Frame(40)), 12));
        assert!(!check(object(4, Top::Extent(8)), 4));
        // The high word of the `double` (`[8, 12)`) is `a0`'s too.
        assert!(!check(object(8, Top::Extent(12)), 4));
        assert!(check(object(8, Top::Extent(12)), 12));
    }
}
