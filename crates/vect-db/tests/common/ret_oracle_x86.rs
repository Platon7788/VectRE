//! A static oracle of its own for an x86 function's own `EdxNotOwn` fact
//! ([`own_edx_fact`]), sharing no code with `kept_edx` / `edx_vn` /
//! `edx_calls` and reading no frame of the analyses (`vect_db::frame`): the
//! second line behind the dynamic one ([`super::ret_dyn`]). It places
//! memory accesses by its own walk of the stack pointer ([`sp_offsets`]).
//!
//! Its rule, a greatest fixpoint over the values: a value is the
//! function's own when it is the stack pointer at the entry, a constant, a
//! result of an import none of whose inputs is not own, a φ of own values,
//! an operation of own values (the upper half of an integer register's
//! slot is no value; `x & 0`, `x | -1`, `x * 0` none of `x`), or a load of
//! a slot the walk places below the incoming argument area, no pointer may
//! reach while a call or a store through an unplaced address may write
//! there, no call may write as its own — at or below the call's SP plus
//! the bytes raised right after it (its arguments), once it may run between
//! the slot's stores and the load —, and that only placed stores of own
//! values write. Everything else — a register's entry value, the argument
//! area, memory through a pointer or at a constant address, the result of
//! any call but an import (a found callee, code not found, an indirect
//! call: any function of the image) — may be the caller's `edx` handed in
//! and read back. An indirect tail is a fact only through an import slot
//! (the import's declared `edx:eax`, the input it shares with the
//! analyses). An import's inputs: the values stored in its argument
//! window, in an escaped slot or at a place not known, and the registers it
//! may take by the oracle's own reading of its name ([`import_regs`]: the
//! demangled convention of a `?..` name, `@name@N`, the C runtime's table;
//! `edx` of any import not declared `__int64`, `ecx` of any whose
//! convention is not known); one declared to return `edx:eax` (the
//! analyses' input, `vect_db::import_signature`) has its own high half,
//! whatever it is handed. The lowest escaped frame offset is the
//! walk's too: a frame address stored, used in anything but an address or
//! an address computation, or left in a register (but SP and the frame
//! pointer) at a call.

use std::collections::{HashMap, HashSet};

use vect_db::queries::{Function, vir_ssa};
use vect_db::{Database, ImageInput, iat_name, import_signature};
use vect_decomp::{Abi, ValueKind};
use vect_ir::{Location, OpCode, Operand, Origin, SsaFunc, SsaOp, ValueId, Varnode};

use super::oracle_ssa::reaching;

/// Whether the own `EdxNotOwn` fact at `at` of `f` holds; `Err`: why not.
pub fn own_edx_fact(db: &Database, img: ImageInput, f: u64, at: u64) -> Result<(), String> {
    let func = Function::new(db, f);
    let Ok(ssa) = vir_ssa(db, img, func) else { return Err("SSA refused".into()) };
    let abi = Abi::for_bits(32);
    let rdx = abi.ret_hi.expect("x86 edx");
    let here: Vec<&SsaOp> =
        ssa.blocks.iter().flat_map(|b| &b.ops).filter(|o| o.addr == at).collect();
    let w = Walk::new(db, img, ssa);
    if let Some(jump) = here.iter().find(|o| o.code == OpCode::BranchInd) {
        // Only through an import slot: the analyses' input, the import's
        // declaration, says its result (`edx:eax`) — not checked here.
        return match w.slot_of(jump).filter(|&slot| iat_name(db, img, slot).is_ok()) {
            Some(_) => Ok(()),
            None => Err(format!("an indirect tail at {at:#x} may keep edx")),
        };
    }
    let own = w.own_values();
    let leaves: Vec<ValueId> = if let Some(call) =
        here.iter().find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
    {
        match w.kind(call) {
            Kind::Found => {
                return Err(format!("own fact at {at:#x}, a call that may hand anything back"));
            }
            // Its `edx` by its declaration.
            Kind::Import { wide: true, .. } => return Ok(()),
            Kind::Import { wide: false, .. } => {}
        }
        ssa.call_results().get(&call.addr).cloned().unwrap_or_default()
    } else {
        here.iter().filter_map(|o| o.output).collect()
    };
    let leaves: Vec<ValueId> = leaves
        .into_iter()
        .filter(|v| ssa.values[v.index()].location == Location::Slot(rdx))
        .collect();
    if leaves.is_empty() {
        return Err(format!("no edx written at {at:#x}"));
    }
    match leaves.iter().find(|v| !own[v.index()]) {
        None => Ok(()),
        Some(v) => Err(format!("the edx written at {at:#x} ({v:?}) may be the caller's own")),
    }
}

/// A value as an address, by [`sp_offsets`]: not yet known, an offset from
/// the entry SP, derived from SP but not placed, or not from SP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Off {
    Top,
    K(i64),
    Framed,
    Out,
}

fn meet(a: Off, b: Off) -> Off {
    match (a, b) {
        (Off::Top, x) | (x, Off::Top) => x,
        (x, y) if x == y => x,
        (Off::Out, Off::Out) => Off::Out,
        _ => Off::Framed,
    }
}

/// A constant operand as a signed number of its width.
fn signed(o: &Operand) -> Option<i64> {
    match *o {
        Operand::Const { value, size } => Some(match size {
            1 => value as u8 as i8 as i64,
            2 => value as u16 as i16 as i64,
            4 => value as u32 as i32 as i64,
            _ => value as i64,
        }),
        Operand::Value(_) => None,
    }
}

/// Each value's relation to the entry SP, by the oracle's own walk: the
/// entry SP is 0, `+`/`-` of a constant, copies and the register's
/// rebuilds in its slot move it, a φ of one offset keeps it, anything else
/// of SP is in the frame but not placed.
fn sp_offsets(ssa: &SsaFunc, sp: Varnode) -> Vec<Off> {
    let mut off: Vec<Off> = ssa
        .values
        .iter()
        .map(|v| match v.origin {
            Origin::Entry if v.location == Location::Slot(sp) => Off::K(0),
            Origin::Entry | Origin::Call { .. } => Off::Out,
            Origin::Op | Origin::Phi => Off::Top,
        })
        .collect();
    let of = |off: &[Off], o: &Operand| match *o {
        Operand::Value(v) => off[v.index()],
        Operand::Const { .. } => Off::Out,
    };
    for _ in 0..64 {
        let mut changed = false;
        for b in &ssa.blocks {
            for p in &b.phis {
                let m = p.args.iter().fold(Off::Top, |m, &(_, a)| meet(m, off[a.index()]));
                if m != off[p.output.index()] {
                    off[p.output.index()] = m;
                    changed = true;
                }
            }
            for op in &b.ops {
                let Some(out) = op.output else { continue };
                let ins: Vec<Off> = op.inputs.iter().map(|i| of(&off, i)).collect();
                let k = |i: usize| op.inputs.get(i).and_then(signed);
                let v = match (op.code, ins.as_slice()) {
                    (_, i) if i.contains(&Off::Top) => Off::Top,
                    (OpCode::Load, _) => Off::Out,
                    (OpCode::Copy, [x]) => *x,
                    // A 32-bit register lives in the low half of its
                    // eight-byte slot: the cut at 0 is the register, the
                    // upper half no value, the rebuild the new low half.
                    (OpCode::SubPiece, [x, _]) if k(1) == Some(0) => *x,
                    (OpCode::SubPiece, _) => Off::Out,
                    (OpCode::Piece, [_, lo]) => *lo,
                    (OpCode::IntAdd, [Off::K(a), _]) if k(1).is_some() => {
                        Off::K(a + k(1).unwrap_or(0))
                    }
                    (OpCode::IntAdd, [_, Off::K(a)]) if k(0).is_some() => {
                        Off::K(a + k(0).unwrap_or(0))
                    }
                    (OpCode::IntSub, [Off::K(a), _]) if k(1).is_some() => {
                        Off::K(a - k(1).unwrap_or(0))
                    }
                    (_, i) if i.iter().any(|x| *x != Off::Out) => Off::Framed,
                    _ => Off::Out,
                };
                let next = match off[out.index()] {
                    Off::Top => v,
                    cur => meet(cur, v),
                };
                if next != off[out.index()] {
                    off[out.index()] = next;
                    changed = true;
                }
            }
        }
        if !changed {
            return off;
        }
    }
    // No fixpoint in the rounds: nothing of SP is placed.
    off.iter().map(|o| if matches!(o, Off::Out) { Off::Out } else { Off::Framed }).collect()
}

/// What a call's results may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Anything the caller supplies.
    Found,
    /// An import (`regs`: the registers it may take, [`import_regs`];
    /// `wide`: declared to return
    /// `edx:eax`, its `edx` the result's high half whatever it is handed).
    Import { regs: Regs, wide: bool },
}

/// The registers an import may take ([`import_regs`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Regs {
    ecx: bool,
    edx: bool,
}

/// The oracle's own reading of what an x86 import named `name` takes in
/// registers (`wide`: declared to return `edx:eax`). The convention comes
/// from the demangler for a `?..` name (`__thiscall` and `__fastcall` take
/// `ecx`), from the decoration for `@name@N` (`__fastcall`) and, for an
/// undecorated name, from the C runtime's table (`__cdecl`: none); any
/// other name — undecorated, an ordinal — may take `ecx`. `edx` is taken
/// by every import but one declared `edx:eax` outside `__fastcall`: one
/// that does not touch it hands the caller's back.
fn import_regs(name: &str, wide: bool) -> Regs {
    use rdex::facts::{CallingConvention, MsvcSymbol, msvc_structured};
    let (ecx, fast) = if name.starts_with('?') {
        match msvc_structured(name).ok().and_then(|a| a.structure.ok()) {
            Some(MsvcSymbol::Function(f)) => match f.signature.calling_convention {
                CallingConvention::Cdecl | CallingConvention::Stdcall => (false, false),
                CallingConvention::Thiscall => (true, false),
                _ => (true, true),
            },
            _ => (true, true),
        }
    } else if name.starts_with('@') {
        (true, true)
    } else if import_signature(name, 32).is_some() {
        (false, false)
    } else {
        (true, true)
    };
    Regs { ecx, edx: fast || !wide }
}

/// A call: its place, the SP at it, the bytes raised right after it.
struct Call {
    block: usize,
    index: usize,
    sp: Option<i64>,
    window: i64,
    kind: Kind,
    results: Vec<ValueId>,
}

/// A store: where, how many bytes, the value stored (`None`: a constant),
/// and its operation (block, index).
type Stored = (Off, u16, Option<ValueId>, (usize, usize));

/// The function as the oracle reads it.
struct Walk<'a> {
    ssa: &'a SsaFunc,
    abi: Abi,
    off: Vec<Off>,
    calls: Vec<Call>,
    imports: HashMap<u64, (Regs, bool)>,
}

impl<'a> Walk<'a> {
    fn new(db: &'a Database, img: ImageInput, ssa: &'a SsaFunc) -> Walk<'a> {
        let abi = Abi::for_bits(32);
        let off = sp_offsets(ssa, abi.sp);
        // A load from a constant address naming an import slot.
        let slots = slot_loads(ssa);
        let mut imports = HashMap::new();
        for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
            if op.code != OpCode::CallInd {
                continue;
            }
            let Some(Operand::Value(t)) = op.inputs.first() else { continue };
            let Some(&slot) = slots.get(t) else { continue };
            if let Ok(n) = iat_name(db, img, slot) {
                let name = n.token.rsplit_once('!').map_or(n.token.clone(), |(_, x)| x.to_owned());
                let wide = import_signature(&name, 32)
                    .and_then(|s| s.ret)
                    .is_some_and(|r| r.kind == ValueKind::Int && r.size == 8);
                imports.insert(op.addr, (import_regs(&name, wide), wide));
            }
        }
        let mut w = Walk { ssa, abi, off, calls: Vec::new(), imports };
        let results = ssa.call_results();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (i, op) in b.ops.iter().enumerate() {
                if !matches!(op.code, OpCode::Call | OpCode::CallInd) {
                    continue;
                }
                let sp = w.sp_at(bi, i);
                // The SP after the call, then each raise right after it.
                let mut top = w.sp_at(bi, i + 1);
                for later in &b.ops[i + 1..] {
                    let Some(o) = later.output else { continue };
                    if ssa.values[o.index()].location != Location::Slot(w.abi.sp) {
                        continue;
                    }
                    match (w.off[o.index()], top) {
                        (Off::K(v), Some(t)) if v > t => top = Some(v),
                        _ => break,
                    }
                }
                let window = match (sp, top) {
                    (Some(s), Some(t)) if t >= s => t - s,
                    _ => 0,
                };
                let kind = w.kind(op);
                let res = results.get(&op.addr).cloned().unwrap_or_default();
                w.calls.push(Call { block: bi, index: i, sp, window, kind, results: res });
            }
        }
        w
    }

    /// The SP before operation `index` of block `block`, if one offset.
    fn sp_at(&self, block: usize, index: usize) -> Option<i64> {
        let vs = reaching(self.ssa, block, index, self.abi.sp);
        let mut k = None;
        for v in vs {
            match (self.off[v.index()], k) {
                (Off::K(x), None) => k = Some(x),
                (Off::K(x), Some(y)) if x == y => {}
                _ => return None,
            }
        }
        k
    }

    /// The constant slot an indirect jump or call goes through.
    fn slot_of(&self, op: &SsaOp) -> Option<u64> {
        let Some(Operand::Value(t)) = op.inputs.first() else { return None };
        slot_loads(self.ssa).get(t).copied()
    }

    /// A call through an import slot is an import; any other may hand
    /// anything back.
    fn kind(&self, op: &SsaOp) -> Kind {
        match self.imports.get(&op.addr) {
            Some(&(regs, wide)) if op.code == OpCode::CallInd => Kind::Import { regs, wide },
            _ => Kind::Found,
        }
    }

    fn at(&self, addr: Option<&Operand>) -> Off {
        match addr {
            Some(Operand::Value(a)) => match self.off[a.index()] {
                Off::Top => Off::Framed,
                x => x,
            },
            _ => Off::Out,
        }
    }

    /// The lowest frame offset an escaped frame address points at
    /// (`i64::MIN`: one not placed; `i64::MAX`: none escapes).
    fn lowest_escape(&self) -> i64 {
        let ssa = self.ssa;
        let framed = |v: ValueId| match self.off[v.index()] {
            Off::K(k) => Some(k),
            Off::Framed | Off::Top => Some(i64::MIN),
            Off::Out => None,
        };
        let mut floor = i64::MAX;
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (i, op) in b.ops.iter().enumerate() {
                for (n, input) in op.inputs.iter().enumerate() {
                    let Operand::Value(v) = *input else { continue };
                    let Some(k) = framed(v) else { continue };
                    let address = n == 0 && matches!(op.code, OpCode::Load | OpCode::Store);
                    let derived = op.output.is_some_and(|o| framed(o).is_some());
                    if !address && !derived {
                        floor = floor.min(k);
                    }
                }
                if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                    let abi = &self.abi;
                    let regs = [abi.ret_int, abi.ret_hi.expect("edx")]
                        .into_iter()
                        .chain(abi.fastcall_args.iter().copied())
                        .chain(abi.nonvolatile.iter().copied())
                        .filter(|&r| r != abi.sp && r != abi.fp);
                    for r in regs {
                        for v in reaching(ssa, bi, i, r) {
                            if let Some(k) = framed(v) {
                                floor = floor.min(k);
                            }
                        }
                    }
                }
            }
        }
        floor
    }

    /// Per value: the function's own (the module's rule).
    fn own_values(&self) -> Vec<bool> {
        let ssa = self.ssa;
        let abi = &self.abi;
        let gprs: Vec<Varnode> = [abi.ret_int, abi.ret_hi.expect("edx"), abi.fp, abi.sp]
            .into_iter()
            .chain(abi.fastcall_args.iter().copied())
            .chain(abi.nonvolatile.iter().copied())
            .collect();
        // Every operation with its place.
        let ops: Vec<(usize, usize, &SsaOp)> = ssa
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(bi, b)| b.ops.iter().enumerate().map(move |(i, o)| (bi, i, o)))
            .collect();
        let floor = self.lowest_escape();
        let reach = Reach::new(ssa);
        let size = |o: &Operand| match *o {
            Operand::Value(v) => ssa.values[v.index()].size,
            Operand::Const { size, .. } => size,
        };
        // Stores: place, size, value, where.
        let stores: Vec<Stored> = ops
            .iter()
            .filter(|o| o.2.code == OpCode::Store)
            .filter_map(|&(b, i, o)| {
                let v = o.inputs.get(1)?;
                let value = match *v {
                    Operand::Value(x) => Some(x),
                    Operand::Const { .. } => None,
                };
                Some((self.at(o.inputs.first()), size(v), value, (b, i)))
            })
            .collect();
        let unplaced = stores.iter().any(|s| s.0 == Off::Framed);
        let through_pointer = stores.iter().any(|s| s.0 == Off::Out);
        let calls = !self.calls.is_empty();
        let mut own: Vec<bool> = ssa
            .values
            .iter()
            .map(|v| match v.origin {
                Origin::Entry => v.location == Location::Slot(abi.sp),
                Origin::Call { .. } => false,
                Origin::Op | Origin::Phi => true,
            })
            .collect();
        for call in self.calls.iter().filter(|c| c.kind != Kind::Found) {
            for v in &call.results {
                own[v.index()] = true;
            }
        }
        let is_own = |own: &[bool], o: &Operand| match *o {
            Operand::Value(v) => own[v.index()],
            Operand::Const { .. } => true,
        };
        loop {
            let mut changed = false;
            // An import's results: every input own.
            for call in &self.calls {
                let Kind::Import { regs, .. } = call.kind else { continue };
                if call.results.iter().all(|v| !own[v.index()]) {
                    continue;
                }
                let ecx = abi.fastcall_args.first().copied().filter(|_| regs.ecx);
                // No version reaching the call: the entry value.
                let reg_in = ecx.into_iter().chain(abi.ret_hi.filter(|_| regs.edx)).any(|r| {
                    let vs = reaching(ssa, call.block, call.index, r);
                    vs.is_empty() || vs.iter().any(|v| !own[v.index()])
                });
                let stored_in = stores.iter().any(|&(w, n, v, _)| {
                    v.is_some_and(|v| !own[v.index()])
                        && match (w, call.sp) {
                            (Off::K(j), Some(sp)) => {
                                let end = j + i64::from(n);
                                (j < sp + call.window && end > sp) || end > floor
                            }
                            _ => true,
                        }
                });
                if reg_in || stored_in {
                    for v in &call.results {
                        own[v.index()] = false;
                    }
                    changed = true;
                }
            }
            for &(lb, li, op) in &ops {
                let Some(out) = op.output else { continue };
                if !own[out.index()] {
                    continue;
                }
                let s = ssa.values[out.index()].size;
                let mask = if s >= 8 { u64::MAX } else { (1u64 << (u32::from(s) * 8)) - 1 };
                let constant = op.inputs.iter().any(|i| match (*i, op.code) {
                    (Operand::Const { value, .. }, OpCode::IntOr) => value & mask == mask,
                    (Operand::Const { value, .. }, OpCode::IntAnd | OpCode::IntMult) => {
                        value & mask == 0
                    }
                    _ => false,
                });
                let now = match op.code {
                    _ if constant => true,
                    OpCode::Load => match self.at(op.inputs.first()) {
                        Off::K(k) => {
                            let incoming = k + i64::from(s) > 4;
                            let pointer_may =
                                k + i64::from(s) > floor && (calls || through_pointer);
                            let overlap = |w: &Off, n: u16| match *w {
                                Off::K(j) => j < k + i64::from(s) && k < j + i64::from(n),
                                _ => false,
                            };
                            let mine: Vec<(usize, usize)> = stores
                                .iter()
                                .filter(|st| overlap(&st.0, st.1))
                                .map(|st| st.3)
                                .collect();
                            let callee = self.calls.iter().any(|c| {
                                c.sp.is_none_or(|sp| k < sp + c.window)
                                    && reach.precedes((c.block, c.index), (lb, li))
                                    && (mine.is_empty()
                                        || mine
                                            .iter()
                                            .any(|&m| reach.precedes(m, (c.block, c.index))))
                            });
                            !incoming
                                && !pointer_may
                                && !unplaced
                                && !callee
                                && stores
                                    .iter()
                                    .filter(|st| overlap(&st.0, st.1))
                                    .all(|st| st.2.is_none_or(|v| own[v.index()]))
                        }
                        Off::Framed | Off::Out | Off::Top => false,
                    },
                    OpCode::SubPiece => {
                        let high = matches!(op.inputs.get(1), Some(Operand::Const { value, .. }) if *value >= 4);
                        let slot = matches!(op.inputs.first(), Some(Operand::Value(x))
                            if matches!(ssa.values[x.index()].location, Location::Slot(r) if gprs.contains(&r)));
                        (high && slot) || op.inputs.first().is_none_or(|i| is_own(&own, i))
                    }
                    _ => op.inputs.iter().all(|i| is_own(&own, i)),
                };
                if !now {
                    own[out.index()] = false;
                    changed = true;
                }
            }
            for p in ssa.blocks.iter().flat_map(|b| &b.phis) {
                if own[p.output.index()] && p.args.iter().any(|&(_, a)| !own[a.index()]) {
                    own[p.output.index()] = false;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        own
    }
}

/// The loads from a constant address (directly, or through a copy of the
/// constant): loaded value → address.
fn slot_loads(ssa: &SsaFunc) -> HashMap<ValueId, u64> {
    let ops = || ssa.blocks.iter().flat_map(|b| &b.ops);
    let consts: HashMap<ValueId, u64> = ops()
        .filter(|o| o.code == OpCode::Copy)
        .filter_map(|o| match (o.output, o.inputs.first()) {
            (Some(v), Some(Operand::Const { value, .. })) => Some((v, *value)),
            _ => None,
        })
        .collect();
    ops()
        .filter(|o| o.code == OpCode::Load)
        .filter_map(|o| {
            let addr = match o.inputs.first()? {
                Operand::Const { value, .. } => *value,
                Operand::Value(a) => *consts.get(a)?,
            };
            Some((o.output?, addr))
        })
        .collect()
}

/// Which blocks each block reaches (by one edge or more).
struct Reach {
    from: Vec<HashSet<usize>>,
}

impl Reach {
    fn new(ssa: &SsaFunc) -> Reach {
        let succs: Vec<Vec<usize>> =
            ssa.blocks.iter().map(|b| b.succs.iter().map(|s| s.index()).collect()).collect();
        let from = (0..succs.len())
            .map(|b| {
                let mut seen = HashSet::new();
                let mut work = succs[b].clone();
                while let Some(x) = work.pop() {
                    if seen.insert(x) {
                        work.extend(succs[x].iter().copied());
                    }
                }
                seen
            })
            .collect();
        Reach { from }
    }

    /// Whether the operation at `a` may run before the one at `b`.
    fn precedes(&self, a: (usize, usize), b: (usize, usize)) -> bool {
        (a.0 == b.0 && a.1 < b.1) || self.from[a.0].contains(&b.0)
    }
}
