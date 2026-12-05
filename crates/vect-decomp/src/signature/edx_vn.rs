//! x86: what an operation's `edx` at an exit is to the caller
//! ([`EdxVn::leaf`]) — the caller's own `edx` brought back, a callee's
//! `edx` handed on, a value that may be either, or one the function
//! computed. An exit's `edx` counts as computed (no caller keeps `edx`
//! across the call) only where value numbering proves it is not the entry
//! `edx`: the numbering sees through register copies (`mov esi, edx; ..;
//! mov edx, esi`), slot rebuilds (`Piece(SubPiece(old, 4), new)`), φs and
//! stack round trips at offsets the frame places (`push edx; ..; pop
//! edx`); a value depending on the entry `edx` in any other way — through
//! a slot the frame cannot place (after `and esp, -8`), an operation that
//! may be the identity (`add edx, 0`), a callee that may keep `edx` — may
//! be the caller's own: no proof.
//!
//! The caller's `edx` reaches the function by more than `edx` itself, and
//! more ways than any list of them names: handed in (`push edx; call f` —
//! `f` loading its argument into `edx`; `mov ecx, edx` for a `__fastcall`;
//! any register under `/LTCG`), stored where `f` reads it (a pointer
//! argument, a pointer to the argument area kept in a local — `va_list`,
//! a global), or handed back by a callee reading any of these. So a value
//! counts as the function's own only by what it positively is: a constant,
//! a result of an import none of whose inputs may be the caller's
//! ([`super::edx_calls`]), an operation of own values, or a load of a frame
//! slot the frame places below the incoming argument area that nothing but
//! the function's placed stores may write (no pointer reaching it while a
//! store through one or a call may write there; no call between its stores
//! and the load that owns it — at or below the call's SP, or in its
//! argument window: [`super::edx_calls::CallWindows::clobbers`]), reading
//! back own values. Everything else may be the caller's ([`Net::sources`]):
//! a register's entry value (the stack pointer aside: an address), any
//! other load — the argument area, through a pointer, a global, a slot the
//! frame cannot place or a call may write —, any result of a found callee,
//! of code not found as a function or of an indirect call (any of them may
//! read any of these), and an import's given an input that may be the
//! caller's.

use super::edx_calls::{CallKind, CallWindows};
use super::*;

/// Imports [`Net::taint_through_imports`] weighs one by one.
const IMPORTS_MAX: usize = 256;

/// What a value of `edx` at an exit is ([`EdxVn::leaf`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VnLeaf {
    /// The entry `edx` itself, behind copies, rebuilds, φs and round trips.
    Entry,
    /// The `edx` a call left, behind the same.
    Call(u64),
    /// May be the caller's own `edx`: it depends on the entry value or on
    /// a callee's `edx` that may be the entry one, not as a proven copy.
    MayKeep,
    /// Computed by the function from nothing that may be the caller's
    /// `edx`.
    Fresh,
}

/// One low byte of a value: not yet known (the optimistic start of the
/// numbering), byte `pos` of a root (the entry `edx` or a call's), or
/// anything else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Byte {
    Top,
    Of(ValueId, u8),
    No,
}

impl Byte {
    fn meet(self, other: Byte) -> Byte {
        match (self, other) {
            (Byte::Top, x) | (x, Byte::Top) => x,
            (a, b) if a == b => a,
            _ => Byte::No,
        }
    }
}

/// Where a memory access goes: a frame offset the frame places (in the
/// entry's or the realigned SP's coordinates), an address not derived from
/// SP (`Free`: a pointer, a constant), or anywhere in the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loc {
    Known { k: i64, aligned: bool },
    Free,
    Anywhere,
}

impl Loc {
    fn of(frame: &Frame, addr: Option<ValueId>) -> Loc {
        let Some(a) = addr else { return Loc::Free };
        match frame.rel.get(a.index()) {
            Some(Rel::Known(k)) => Loc::Known {
                k: *k,
                aligned: frame
                    .realign
                    .as_ref()
                    .is_some_and(|r| r.aligned.get(a.index()).copied().unwrap_or(false)),
            },
            Some(Rel::Top) => Loc::Free,
            _ => Loc::Anywhere,
        }
    }

    /// Whether `[self, self + n)` and `[other, other + m)` may overlap: a
    /// placed offset and a free address only at or above the lowest frame
    /// address that escapes (`floor`, `frame_dead::escape_floor`: below it
    /// no pointer reaches the frame).
    fn may_alias(self, n: u16, other: Loc, m: u16, floor: i64) -> bool {
        match (self, other) {
            (Loc::Known { k: a, aligned: x }, Loc::Known { k: b, aligned: y }) if x == y => {
                a < b + i64::from(m) && b < a + i64::from(n)
            }
            (Loc::Known { k, aligned: false }, Loc::Free) => k + i64::from(n) > floor,
            (Loc::Free, Loc::Known { k, aligned: false }) => k + i64::from(m) > floor,
            _ => true,
        }
    }
}

/// A store or a load: its operation (index into `ops`), where it goes, how
/// many bytes, and the value stored or loaded.
#[derive(Clone, Copy)]
struct Access {
    op: usize,
    loc: Loc,
    size: u16,
    value: Option<ValueId>,
}

/// A user of a value: an operation (index into `ops`) or a φ (its output).
#[derive(Clone, Copy)]
enum Node {
    Op(usize),
    Phi(ValueId),
}

/// Accesses at placed offsets, by place: what may alias one is found by its
/// neighbouring offsets, not by every access of the function.
struct ByPlace {
    at: ImageHashMap<(i64, bool), Vec<usize>>,
    widest: i64,
}

impl ByPlace {
    fn new(list: &[Access]) -> ByPlace {
        let mut at: ImageHashMap<(i64, bool), Vec<usize>> = ImageHashMap::default();
        for (i, a) in list.iter().enumerate() {
            if let Loc::Known { k, aligned } = a.loc {
                at.entry((k, aligned)).or_default().push(i);
            }
        }
        let widest = list.iter().map(|a| i64::from(a.size)).max().unwrap_or(0);
        ByPlace { at, widest }
    }

    /// The accesses that may start within `[k - widest + 1, k + size)` in
    /// the same coordinates.
    fn near(&self, k: i64, aligned: bool, size: u16) -> Vec<usize> {
        let mut out = Vec::new();
        for a in (k - self.widest + 1)..(k + i64::from(size)) {
            out.extend(self.at.get(&(a, aligned)).into_iter().flatten().copied());
        }
        out
    }
}

/// Value numbering of the `edx` slot ([`VnLeaf`]): per value, its low
/// four bytes as bytes of the roots (`exact`), and whether it depends on a
/// value that may be the caller's `edx` (`taint`).
pub(super) struct EdxVn {
    exact: Vec<[Byte; 4]>,
    taint: Vec<bool>,
    /// The imports given an input that may be the caller's, by address.
    tainted_imports: ImageHashSet<u64>,
}

fn value(o: &Operand) -> Option<ValueId> {
    match *o {
        Operand::Value(v) => Some(v),
        Operand::Const { .. } => None,
    }
}

/// The integer registers' slots of `abi` (the stack pointer among them):
/// eight bytes each, of which the register's value is the low four on x86.
fn gprs(abi: &Abi) -> SmallVec<[Varnode; 8]> {
    let mut r: SmallVec<[Varnode; 8]> = SmallVec::new();
    let regs = [abi.ret_int, abi.fp, abi.sp].into_iter().chain(abi.ret_hi);
    for v in regs.chain(abi.fastcall_args.iter().copied()).chain(abi.nonvolatile.iter().copied()) {
        if !r.contains(&v) {
            r.push(v);
        }
    }
    r
}

/// A φ: its output and its arguments.
type PhiOf<'a> = (ValueId, &'a [(BlockId, ValueId)]);

/// The function as the numbering walks it: its operations and φs in one
/// order, the users of each value, the loads and where they read.
struct Net<'a> {
    ssa: &'a SsaFunc,
    frame: &'a Frame,
    hi: Varnode,
    ops: Vec<&'a SsaOp>,
    phis: Vec<PhiOf<'a>>,
    users: Vec<SmallVec<[Node; 2]>>,
    loads: Vec<Access>,
    loads_at: ByPlace,
    /// The lowest frame offset an escaped frame address points at
    /// (`i64::MIN`: an offset lost, anywhere): [`Loc::may_alias`].
    floor: i64,
    /// The integer registers' slots ([`gprs`]).
    gprs: SmallVec<[Varnode; 8]>,
    /// The loads reading back stored values ([`EdxVn::read_back`]), by
    /// operation.
    back: ImageHashMap<usize, Vec<ValueId>>,
    /// The function calls anything: a callee may write the frame wherever
    /// a pointer reaches it.
    calls: bool,
    /// The calls and what they may write without a pointer.
    windows: CallWindows,
    stores: Vec<Access>,
}

impl EdxVn {
    /// The numbering of `ssa` for the slot `abi.ret_hi`; `results`: the
    /// calls' results by address; `kind`: what the call at an address may
    /// hand back ([`CallKind`]).
    pub(super) fn new(
        ssa: &SsaFunc,
        frame: &Frame,
        abi: &Abi,
        results: &ImageHashMap<u64, Vec<ValueId>>,
        kind: impl Fn(u64) -> CallKind,
    ) -> EdxVn {
        let net = Net::new(ssa, frame, abi);
        let exact = net.exact();
        let sources = net.sources(abi, results, &kind);
        let (taint, tainted_imports) = net.taint_through_imports(abi, results, &kind, sources);
        EdxVn { exact, taint, tainted_imports }
    }

    /// Whether the import called at `at` may be given an input that may be
    /// the caller's (its results may then be).
    pub(super) fn import_tainted(&self, at: u64) -> bool {
        self.tainted_imports.contains(&at)
    }
}

impl<'a> Net<'a> {
    fn new(ssa: &'a SsaFunc, frame: &'a Frame, abi: &Abi) -> Net<'a> {
        let hi = abi.ret_hi.expect("x86: edx");
        let floor = crate::frame_dead::escape_floor(ssa, frame, abi).unwrap_or(i64::MIN);
        let n = ssa.values.len();
        let ops: Vec<&SsaOp> = ssa.blocks.iter().flat_map(|b| &b.ops).collect();
        let phis: Vec<PhiOf<'a>> = ssa
            .blocks
            .iter()
            .flat_map(|b| &b.phis)
            .map(|p| (p.output, p.args.as_slice()))
            .collect();
        let size = |v: ValueId| ssa.values[v.index()].size;
        let mut users: Vec<SmallVec<[Node; 2]>> = vec![SmallVec::new(); n];
        for (i, op) in ops.iter().enumerate() {
            for v in op.inputs.iter().filter_map(value) {
                users[v.index()].push(Node::Op(i));
            }
        }
        for &(out, args) in &phis {
            for &(_, a) in args {
                users[a.index()].push(Node::Phi(out));
            }
        }
        let (mut stores, mut loads) = (Vec::new(), Vec::new());
        for (i, op) in ops.iter().enumerate() {
            let loc = Loc::of(frame, op.inputs.first().and_then(value));
            match (op.code, op.inputs.get(1), op.output) {
                (OpCode::Store, Some(stored), _) => {
                    let size = match *stored {
                        Operand::Value(v) => size(v),
                        Operand::Const { size, .. } => size,
                    };
                    stores.push(Access { op: i, loc, size, value: value(stored) });
                }
                (OpCode::Load, _, Some(out)) => {
                    loads.push(Access { op: i, loc, size: size(out), value: Some(out) });
                }
                _ => {}
            }
        }
        let (stores_at, loads_at) = (ByPlace::new(&stores), ByPlace::new(&loads));
        let calls = ops.iter().any(|o| matches!(o.code, OpCode::Call | OpCode::CallInd));
        let windows = CallWindows::new(ssa, frame, abi);
        let unplaced: Vec<&Access> =
            stores.iter().filter(|s| !matches!(s.loc, Loc::Known { .. })).collect();
        // A load's exact bytes are the stores' at its place
        // ([`EdxVn::read_back`]): a stored value is a user of those loads.
        // A slot something else may write — a store the frame does not
        // place, a callee through an escaped address — reads back nothing.
        let mut back: ImageHashMap<usize, Vec<ValueId>> = ImageHashMap::default();
        for l in &loads {
            let Loc::Known { k, aligned } = l.loc else { continue };
            let mut found = Vec::new();
            for si in stores_at.near(k, aligned, l.size) {
                if l.loc.may_alias(l.size, stores[si].loc, stores[si].size, floor) {
                    found.push(si);
                    if let Some(v) = stores[si].value {
                        users[v.index()].push(Node::Op(l.op));
                    }
                }
            }
            let mine: Vec<usize> = found.iter().map(|&si| stores[si].op).collect();
            let foreign = (calls && l.loc.may_alias(l.size, Loc::Free, 1, floor))
                || unplaced.iter().any(|s| l.loc.may_alias(l.size, s.loc, s.size, floor))
                || windows.clobbers(l.op, k, aligned, &mine);
            if foreign {
                continue;
            }
            if let Some(values) = EdxVn::read_back(l, &stores, &found) {
                back.insert(l.op, values);
            }
        }
        Net {
            ssa,
            frame,
            hi,
            ops,
            phis,
            users,
            loads,
            loads_at,
            floor,
            gprs: gprs(abi),
            back,
            calls,
            windows,
            stores,
        }
    }

    /// Whether a call may write the placed slot a load reads
    /// ([`CallWindows::clobbers`]) after the stores at its place.
    fn call_writes(&self, l: &Access) -> bool {
        let Loc::Known { k, aligned } = l.loc else { return true };
        let mine: Vec<usize> = self
            .stores
            .iter()
            .filter(|s| matches!(s.loc, Loc::Known { .. }))
            .filter(|s| l.loc.may_alias(l.size, s.loc, s.size, self.floor))
            .map(|s| s.op)
            .collect();
        self.windows.clobbers(l.op, k, aligned, &mine)
    }

    /// The exact bytes of every value: optimistic, to a fixpoint (a byte
    /// only falls, `Top` → a root's → `No`).
    fn exact(&self) -> Vec<[Byte; 4]> {
        let Net { ssa, ops, phis, users, hi, back, .. } = self;
        let size = |v: ValueId| ssa.values[v.index()].size;
        let root = |v: ValueId| {
            let def = ssa.values[v.index()];
            def.location == Location::Slot(*hi)
                && matches!(def.origin, Origin::Entry | Origin::Call { .. })
        };
        let phi_at: ImageHashMap<ValueId, usize> =
            phis.iter().enumerate().map(|(i, &(o, _))| (o, i)).collect();
        let mut exact = vec![[Byte::Top; 4]; ssa.values.len()];
        for (i, v) in ssa.values.iter().enumerate() {
            if matches!(v.origin, Origin::Entry | Origin::Call { .. }) {
                exact[i] = [Byte::No; 4];
            }
        }
        let inputs = ops.iter().flat_map(|o| o.inputs.iter().filter_map(value));
        let args = phis.iter().flat_map(|&(_, a)| a.iter().map(|&(_, x)| x));
        for v in inputs.chain(args) {
            if root(v) {
                exact[v.index()] = std::array::from_fn(|j| Byte::Of(v, j as u8));
            }
        }
        let mut work: Vec<Node> = (0..ops.len()).map(Node::Op).collect();
        work.extend(phis.iter().map(|&(o, _)| Node::Phi(o)));
        while let Some(node) = work.pop() {
            let (out, bytes) = match node {
                Node::Phi(out) => {
                    let mut bytes = [Byte::Top; 4];
                    for &(_, a) in phis[phi_at[&out]].1 {
                        for (j, b) in bytes.iter_mut().enumerate() {
                            *b = b.meet(exact[a.index()][j]);
                        }
                    }
                    (out, bytes)
                }
                Node::Op(i) => {
                    let op = ops[i];
                    let Some(out) = op.output else { continue };
                    let bytes = match (op.code, back.get(&i)) {
                        (OpCode::Load, Some(stored)) => {
                            let mut bytes = [Byte::Top; 4];
                            for v in stored {
                                for (j, b) in bytes.iter_mut().enumerate() {
                                    *b = b.meet(exact[v.index()][j]);
                                }
                            }
                            bytes
                        }
                        (OpCode::Load, _) => [Byte::No; 4],
                        _ => EdxVn::op_bytes(&exact, op, size),
                    };
                    // Bytes past the value's own size are none of its.
                    let s = usize::from(size(out));
                    (out, std::array::from_fn(|j| if j < s { bytes[j] } else { Byte::No }))
                }
            };
            let cur = exact[out.index()];
            // Only falls: a byte the inputs no longer give is none.
            let next: [Byte; 4] = std::array::from_fn(|j| cur[j].meet(bytes[j]));
            if next != cur {
                exact[out.index()] = next;
                work.extend(users[out.index()].iter().copied());
            }
        }
        exact
    }

    /// The values that may be the caller's `edx` by themselves — whatever
    /// is not positively the function's own (the module's rule): an entry
    /// value of any register but the stack pointer, any result of a call
    /// but an import's (`kind`; `results`: by address), and any load but
    /// one of a slot the frame places below the incoming argument area
    /// ([`Self::incoming`]) that no call may write — through an escaped
    /// address, or as its own ([`Self::call_writes`]) — what such a slot
    /// holds comes through the stores the numbering follows.
    fn sources(
        &self,
        abi: &Abi,
        results: &ImageHashMap<u64, Vec<ValueId>>,
        kind: &impl Fn(u64) -> CallKind,
    ) -> Vec<usize> {
        let ssa = self.ssa;
        let mut out: Vec<usize> = ssa
            .values
            .iter()
            .enumerate()
            .filter(|(_, v)| {
                matches!(v.origin, Origin::Entry) && v.location != Location::Slot(abi.sp)
            })
            .map(|(i, _)| i)
            .collect();
        for (&at, values) in results {
            if kind(at) == CallKind::Found {
                out.extend(values.iter().map(|v| v.index()));
            }
        }
        for l in &self.loads {
            let addr = self.ops[l.op].inputs.first().and_then(value);
            let own = matches!(l.loc, Loc::Known { .. })
                && !self.incoming(addr, l.size, abi.ptr)
                && !(self.calls && l.loc.may_alias(l.size, Loc::Free, 1, self.floor))
                && !self.call_writes(l);
            if let Some(out_v) = l.value
                && !own
            {
                out.push(out_v.index());
            }
        }
        out
    }

    /// Whether a load of `size` bytes at `addr` may read the incoming
    /// argument area (at or above the entry SP plus `ptr`, past the return
    /// address): a placed offset reaching it — in the realigned SP's
    /// coordinates (`k` counted from `base - align`) one up to `align`
    /// bytes higher —, an address the frame derives from SP but cannot
    /// place (`Indexed`, `Lost`), one it has not computed. A constant
    /// address or one not derived from SP (`Top`) is none here — a load
    /// through it is no own value anyway ([`Self::sources`]).
    fn incoming(&self, addr: Option<ValueId>, size: u16, ptr: u16) -> bool {
        let Some(a) = addr else { return false };
        let end = |k: i64| k + i64::from(size) > i64::from(ptr);
        match self.frame.rel.get(a.index()) {
            Some(Rel::Known(k)) => match &self.frame.realign {
                Some(r) if r.aligned.get(a.index()).copied().unwrap_or(false) => end(k + r.align),
                _ => end(*k),
            },
            Some(Rel::Top) => false,
            Some(Rel::Indexed(_) | Rel::Lost | Rel::Bottom) | None => true,
        }
    }

    /// [`Self::taint`] with the imports' results among the sources once an
    /// input of theirs is tainted ([`Self::import_fed`]), to a fixpoint;
    /// and the imports so fed, by address. Past [`IMPORTS_MAX`] imports,
    /// every import's results are sources.
    fn taint_through_imports(
        &self,
        abi: &Abi,
        results: &ImageHashMap<u64, Vec<ValueId>>,
        kind: &impl Fn(u64) -> CallKind,
        mut sources: Vec<usize>,
    ) -> (Vec<bool>, ImageHashSet<u64>) {
        let imports: Vec<(usize, u64, ImportRegs)> = self
            .ops
            .iter()
            .enumerate()
            .filter(|(_, o)| matches!(o.code, OpCode::Call | OpCode::CallInd))
            .filter_map(|(i, o)| match kind(o.addr) {
                CallKind::Import(regs) => Some((i, o.addr, regs)),
                CallKind::Found => None,
            })
            .collect();
        let mut fed: ImageHashSet<u64> = ImageHashSet::default();
        let result_of = |at: u64| results.get(&at).into_iter().flatten().map(|v| v.index());
        if imports.len() > IMPORTS_MAX {
            for &(_, at, _) in &imports {
                fed.insert(at);
                sources.extend(result_of(at));
            }
            return (self.taint(sources), fed);
        }
        let entries = entry_values(self.ssa);
        loop {
            let taint = self.taint(sources.clone());
            let mut grew = false;
            for &(op, at, regs) in &imports {
                if !fed.contains(&at) && self.import_fed(abi, results, &entries, op, regs, &taint) {
                    fed.insert(at);
                    sources.extend(result_of(at));
                    grew = true;
                }
            }
            if !grew {
                return (taint, fed);
            }
        }
    }

    /// Whether the import called by operation `op` may be given a tainted
    /// input ([`super::edx_calls`]): a register it may take (`regs`) at the
    /// call, a tainted value stored in its argument window, in an escaped
    /// frame slot, through a pointer, or anywhere a place is not known.
    fn import_fed(
        &self,
        abi: &Abi,
        results: &ImageHashMap<u64, Vec<ValueId>>,
        entries: &ImageHashMap<Varnode, ValueId>,
        op: usize,
        regs: ImportRegs,
        taint: &[bool],
    ) -> bool {
        let (b, i) = self.windows.pos(op);
        let ecx = abi.fastcall_args.first().copied().filter(|_| regs.ecx);
        // No version of the register reaching the call (the function never
        // names it): its entry value, the caller's.
        for slot in ecx.into_iter().chain(abi.ret_hi.filter(|_| regs.edx)) {
            let versions = reaching(self.ssa, results, entries, b, i, slot);
            if versions.is_empty() || versions.iter().any(|v| taint[v.index()]) {
                return true;
            }
        }
        let call = self.windows.at(op);
        self.stores.iter().any(|s| {
            s.value.is_some_and(|v| taint[v.index()])
                && match (s.loc, call.and_then(|c| c.sp.map(|sp| (sp, c.window)))) {
                    (Loc::Known { k, aligned: false }, Some((sp, window))) => {
                        let end = k + i64::from(s.size);
                        (k < sp + window && end > sp) || end > self.floor
                    }
                    _ => true,
                }
        })
    }

    /// Whether each value depends on a source ([`Self::sources`]) —
    /// through every data input (not a load's address; nothing through an
    /// operation absorbing its operand, nor from the upper half of an
    /// integer register's slot), and through memory: a load may read what
    /// any store it may alias wrote.
    fn taint(&self, sources: Vec<usize>) -> Vec<bool> {
        let Net { ssa, frame, ops, users, loads, loads_at, floor, gprs, .. } = self;
        let mut taint = vec![false; ssa.values.len()];
        let mut work: Vec<usize> = Vec::new();
        for i in sources {
            if !std::mem::replace(&mut taint[i], true) {
                work.push(i);
            }
        }
        let absorbs = |op: &SsaOp| {
            let Some(out) = op.output else { return false };
            let s = ssa.values[out.index()].size;
            let mask = if s >= 8 { u64::MAX } else { (1u64 << (u32::from(s) * 8)) - 1 };
            op.inputs.iter().any(|i| match *i {
                Operand::Const { value, .. } => match op.code {
                    OpCode::IntOr => value & mask == mask,
                    OpCode::IntAnd | OpCode::IntMult => value & mask == 0,
                    _ => false,
                },
                Operand::Value(_) => false,
            })
        };
        // Whether `v` (by index) is an input of `op` feeding its value: not
        // cut from at or above byte four of an integer register's slot (its
        // upper half is no register's value) — of a computed value (the
        // high half of a product, `mul`'s `edx`; a `Piece` of `div`'s
        // dividend) it is.
        let feeds = |op: &SsaOp, v: usize| match op.code {
            OpCode::SubPiece => {
                let high =
                    matches!(op.inputs.get(1), Some(&Operand::Const { value, .. }) if value >= 4);
                let slot = matches!(ssa.values[v].location, Location::Slot(r) if gprs.contains(&r));
                !(high && slot)
            }
            _ => true,
        };
        // Loads tainted wholesale, once: every one (a store anywhere in the
        // frame), those a free address may reach (a store there), those
        // anywhere or in the other coordinates (a placed store), and those
        // at free addresses (a placed store a pointer may reach).
        let (mut every, mut every_free, mut free) = (false, false, false);
        let mut loose = [false; 2];
        while let Some(v) = work.pop() {
            for &u in &users[v] {
                let op = match u {
                    Node::Phi(out) => {
                        if !std::mem::replace(&mut taint[out.index()], true) {
                            work.push(out.index());
                        }
                        continue;
                    }
                    Node::Op(i) => ops[i],
                };
                let stored = op.inputs.get(1).and_then(value).is_some_and(|x| x.index() == v);
                let hit: Vec<usize> = match op.code {
                    // The stored value, not the address.
                    OpCode::Store if stored => {
                        let loc = Loc::of(frame, op.inputs.first().and_then(value));
                        let s = ssa.values[v].size;
                        let near = match loc {
                            Loc::Anywhere if !std::mem::replace(&mut every, true) => {
                                (0..loads.len()).collect()
                            }
                            Loc::Free if !std::mem::replace(&mut every_free, true) => {
                                (0..loads.len()).collect()
                            }
                            Loc::Anywhere | Loc::Free => Vec::new(),
                            Loc::Known { k, aligned } => {
                                let mut hit = loads_at.near(k, aligned, s);
                                if !std::mem::replace(&mut loose[usize::from(aligned)], true) {
                                    hit.extend((0..loads.len()).filter(
                                        |&li| match loads[li].loc {
                                            Loc::Known { aligned: a, .. } => a != aligned,
                                            Loc::Anywhere => true,
                                            Loc::Free => false,
                                        },
                                    ));
                                }
                                let reached = aligned || k + i64::from(s) > *floor;
                                if reached && !std::mem::replace(&mut free, true) {
                                    hit.extend(
                                        (0..loads.len()).filter(|&li| loads[li].loc == Loc::Free),
                                    );
                                }
                                hit
                            }
                        };
                        near.into_iter()
                            .filter(|&li| loads[li].loc.may_alias(loads[li].size, loc, s, *floor))
                            .collect()
                    }
                    // A load reads its address, not its value; a stored
                    // value reaching it as a user is the exact-bytes edge.
                    OpCode::Store | OpCode::Load => Vec::new(),
                    _ if absorbs(op) || !feeds(op, v) => Vec::new(),
                    _ => {
                        if let Some(out) = op.output
                            && !std::mem::replace(&mut taint[out.index()], true)
                        {
                            work.push(out.index());
                        }
                        Vec::new()
                    }
                };
                for li in hit {
                    if let Some(out) = loads[li].value
                        && !std::mem::replace(&mut taint[out.index()], true)
                    {
                        work.push(out.index());
                    }
                }
            }
        }
        taint
    }
}

impl EdxVn {
    /// The exact bytes of an operation's value by its inputs': a copy, a
    /// zero extension, a cut and a rebuild move bytes, anything else makes
    /// new ones.
    fn op_bytes(exact: &[[Byte; 4]], op: &SsaOp, size: impl Fn(ValueId) -> u16) -> [Byte; 4] {
        let get = |o: Option<&Operand>, p: u64| -> Byte {
            match o {
                Some(&Operand::Value(x)) if p < 4 && p < u64::from(size(x)) => {
                    exact[x.index()][p as usize]
                }
                _ => Byte::No,
            }
        };
        match op.code {
            OpCode::Copy | OpCode::IntZExt => {
                std::array::from_fn(|j| get(op.inputs.first(), j as u64))
            }
            OpCode::SubPiece => match op.inputs.get(1) {
                Some(&Operand::Const { value: k, .. }) => {
                    std::array::from_fn(|j| get(op.inputs.first(), (j as u64).saturating_add(k)))
                }
                _ => [Byte::No; 4],
            },
            OpCode::Piece => {
                let lo_size = match op.inputs.get(1) {
                    Some(Operand::Value(v)) => u64::from(size(*v)),
                    Some(Operand::Const { size, .. }) => u64::from(*size),
                    None => 0,
                };
                std::array::from_fn(|j| {
                    let j = j as u64;
                    if j < lo_size {
                        get(op.inputs.get(1), j)
                    } else {
                        get(op.inputs.first(), j - lo_size)
                    }
                })
            }
            _ => [Byte::No; 4],
        }
    }

    /// The values `load` reads back: those of the stores at its place
    /// (`places`: those it may alias at placed offsets), when every one of
    /// them writes exactly its bytes; a store anywhere else is no round
    /// trip (it makes the load [`VnLeaf::MayKeep`] at most, by the taint).
    fn read_back(load: &Access, stores: &[Access], places: &[usize]) -> Option<Vec<ValueId>> {
        if places.is_empty() {
            return None;
        }
        places
            .iter()
            .map(|&si| match stores[si] {
                Access { loc, size, value: Some(v), .. }
                    if loc == load.loc && size == load.size =>
                {
                    Some(v)
                }
                _ => None,
            })
            .collect()
    }

    /// What the value `v` (an operation's `edx` version reaching an exit)
    /// is ([`VnLeaf`]).
    pub(super) fn leaf(&self, ssa: &SsaFunc, v: ValueId) -> VnLeaf {
        let bytes = self.exact[v.index()];
        if let Byte::Of(r, 0) = bytes[0]
            && (1..4).all(|j| bytes[j] == Byte::Of(r, j as u8))
        {
            return match ssa.values[r.index()].origin {
                Origin::Call { at } => VnLeaf::Call(at),
                _ => VnLeaf::Entry,
            };
        }
        if self.taint[v.index()] { VnLeaf::MayKeep } else { VnLeaf::Fresh }
    }
}
