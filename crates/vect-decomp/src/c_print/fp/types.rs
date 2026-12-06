//! Which variables, parameters and frame slots are `double` and `float` in C.
//!
//! High knows a value's width, and what is done with it tells a number from
//! bits. Names joined by copies are decided together. A name that gets an
//! integer anywhere stays an integer: its bits become a floating value where
//! one reads it. So does one that is read as bits more often than as a number.
use super::*;

/// How an expression's value is used.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Use {
    /// As a floating value.
    Float,
    /// As an integer.
    Bits,
    /// Written to memory as it is.
    Memory,
    /// Written into an exact declared integer field.
    IntegerCell,
    /// Assigned to the name.
    Into(usize),
}

#[derive(Clone, Default)]
struct Name {
    text: String,
    size: u16,
    /// The names it is copied to and from: a union-find parent.
    group: usize,
    float: u32,
    bits: u32,
    /// No floating value: it gets an integer, or C has a type for it.
    never: bool,
    /// Its bits are seen, by an integer operation or in memory.
    seen: bool,
    /// A native SSE sqrt can compute the raw result without a float ABI hop.
    sse_sqrt: bool,
    integer_cell: bool,
}

#[derive(Default)]
struct Names {
    of: HashMap<String, usize>,
    all: Vec<Name>,
    done: HashSet<(ExprId, Use)>,
}

impl Names {
    fn get(&mut self, text: String, size: u16) -> usize {
        let next = self.all.len();
        let i = *self.of.entry(text.clone()).or_insert(next);
        if i == next {
            self.all.push(Name { text, size, group: i, ..Name::default() });
        }
        let name = &mut self.all[i];
        name.never |= name.size != size || !matches!(size, 4 | 8);
        i
    }

    fn root(&mut self, mut i: usize) -> usize {
        while self.all[i].group != i {
            self.all[i].group = self.all[self.all[i].group].group;
            i = self.all[i].group;
        }
        i
    }

    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.root(a), self.root(b));
        self.all[a].group = b;
    }
}

/// The name `e` prints as, if it is one.
fn name_of(p: &Printer, high: &HighFunc, e: ExprId, names: &mut Names) -> Option<usize> {
    let text = match high.expr(e) {
        _ if stack_address(high, e, &p.abi).is_some() => return None,
        ExprKind::Var(v) => var_c_name(&high.vars[v.index()]),
        ExprKind::Load { addr, class, .. } => slot(p, high, *addr, *class)?,
        _ => return None,
    };
    Some(names.get(text, expr_size(high, e)))
}

/// The frame slot at `addr` as a name; `None`: no slot, or bytes of an array.
fn slot(p: &Printer, high: &HighFunc, addr: ExprId, class: AliasClass) -> Option<String> {
    let offset = frame_slot(high, addr, class, &p.abi)?;
    (!p.frame.memory.backed(offset)).then(|| p.frame.slot_name(offset))
}

fn walk(p: &Printer, high: &HighFunc, e: ExprId, how: Use, names: &mut Names) {
    let mut work = vec![(e, how)];
    while let Some((e, how)) = work.pop() {
        if !names.done.insert((e, how)) {
            continue;
        }
        if let Some(i) = name_of(p, high, e, names) {
            match how {
                Use::Float => names.all[i].float += 1,
                Use::Bits => {
                    names.all[i].bits += 1;
                    names.all[i].seen = true;
                }
                Use::Memory => names.all[i].seen = true,
                Use::IntegerCell => {
                    names.all[i].seen = true;
                    names.all[i].integer_cell = true;
                }
                Use::Into(to) => names.join(i, to),
            }
            continue;
        }
        let (code, args) = match high.expr(e) {
            ExprKind::Load { addr, class, .. } => {
                if frame_slot(high, *addr, *class, &p.abi).is_none() {
                    work.push((*addr, Use::Bits));
                }
                continue;
            }
            ExprKind::Op { code, args, .. } => (*code, args),
            ExprKind::Const { .. } | ExprKind::Var(_) => continue,
        };
        if code == OpCode::Copy {
            work.extend(args.iter().map(|&a| (a, how)));
            continue;
        }
        if let Some((op, args)) = operation(high, e) {
            if let Use::Into(to) = how {
                match result(op) {
                    Some(_) => names.all[to].float += 1,
                    None => names.all[to].never = true,
                }
                names.all[to].sse_sqrt |= sse_sqrt::of_expr(high, e, op).is_some();
            }
            let inner = match op {
                _ if operand(op).is_some() => Use::Float,
                _ => Use::Bits,
            };
            work.extend(args.iter().map(|&a| (a, inner)));
        } else if let Some((_, x)) = sign(high, e) {
            work.push((x, how));
        } else {
            if let Use::Into(to) = how {
                names.all[to].never = true;
            }
            work.extend(args.iter().map(|&a| (a, Use::Bits)));
        }
    }
}

/// The function gets, gives or passes on floating values.
pub(super) fn crosses_calls(high: &HighFunc, sig: &Signature) -> bool {
    sig.ret.is_some_and(|r| r.kind == ValueKind::Float)
        || sig.params.iter().any(|q| q.kind == ValueKind::Float)
        || high.call_types.iter().any(|t| {
            t.doubles != 0 || matches!(t.ret, crate::high::CallResult::Value(ValueKind::Float, _))
        })
}

/// Decide [`Printer::floats`] and [`Printer::seen_bits`].
pub(in super::super) fn find(
    p: &mut Printer,
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    prologue: &[Stmt],
) {
    let floats = high.exprs.iter().any(|e| match e {
        ExprKind::Op { code: OpCode::Intrinsic(id), .. } => scalar_fp(*id).is_some(),
        _ => false,
    });
    if !floats && !crosses_calls(high, sig) {
        return;
    }
    let mut names = Names::default();
    for param in &sig.params {
        let i = names.get(format!("a{}", param.index), param.size);
        match float_param(p, param) {
            true => names.all[i].float += 1,
            false => names.all[i].never = true,
        }
    }
    for v in &high.vars {
        let i = names.get(var_c_name(v), expr_size_of(v));
        names.all[i].never |=
            p.environment.contains_key(&v.id) || matches!(v.hint, TypeHint::Pointer { .. });
    }
    for (&offset, &size) in &p.frame.slots {
        let i = names.get(p.frame.slot_name(offset), size);
        // The slot holds the argument at entry.
        match stack_param_at(offset, sig) {
            Some(param) => {
                let a = names.get(format!("a{}", param.index), param.size);
                names.join(i, a);
            }
            None => names.all[i].never |= offset == 0,
        }
    }
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        statement(p, high, s, &mut names);
    }
    for id in st.root.into_iter().flat_map(|root| regions_preorder(st, root)) {
        let exprs: SmallVec<[ExprId; 3]> = match *st.region(id) {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                SmallVec::from_slice(&[cond])
            }
            Region::For { init, cond, step, .. } => {
                init.into_iter().chain([cond]).chain(step).collect()
            }
            Region::Switch { val, .. } => SmallVec::from_slice(&[val]),
            Region::JumpInd { target } => SmallVec::from_slice(&[target]),
            _ => continue,
        };
        for e in exprs {
            walk(p, high, e, Use::Bits, &mut names);
        }
    }
    let returned: Vec<VarId> = p.returns.values().copied().collect();
    for v in returned {
        let i = names.get(var_c_name(&high.vars[v.index()]), expr_size_of(&high.vars[v.index()]));
        match sig.ret.map(|r| r.kind) {
            Some(ValueKind::Float) => names.all[i].float += 1,
            _ => names.all[i].bits += 1,
        }
    }
    let mut groups: HashMap<usize, Name> = HashMap::new();
    for i in 0..names.all.len() {
        let root = names.root(i);
        let name = &names.all[i];
        let group =
            groups.entry(root).or_insert_with(|| Name { size: name.size, ..Name::default() });
        group.never |= name.never || name.size != group.size;
        group.float += name.float;
        group.bits += name.bits;
        group.seen |= name.seen;
        group.sse_sqrt |= name.sse_sqrt;
        group.integer_cell |= name.integer_cell;
    }
    for i in 0..names.all.len() {
        let group = &groups[&names.root(i)];
        if !group.never
            && !(group.sse_sqrt && group.integer_cell)
            && group.float > 0
            && group.float >= group.bits
        {
            p.floats.insert(names.all[i].text.clone(), group.size);
        }
        if group.seen {
            p.seen_bits.insert(names.all[i].text.clone());
        }
    }
}

fn expr_size_of(v: &Var) -> u16 {
    match v.hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

fn statement(p: &Printer, high: &HighFunc, s: &Stmt, names: &mut Names) {
    match s {
        Stmt::Assign { dst, src, .. } => {
            if p.frame.elides_assign(high, *dst, *src, &p.abi) || p.elided_vars.contains(dst) {
                return;
            }
            let var = &high.vars[dst.index()];
            let to = names.get(var_c_name(var), expr_size_of(var));
            walk(p, high, *src, Use::Into(to), names);
        }
        Stmt::Store { addr, val, size, class, .. } => {
            if p.frame.elides_store(high, s, &p.abi) {
                return;
            }
            let how = match slot(p, high, *addr, *class) {
                Some(name) => Use::Into(names.get(name, *size)),
                None if super::super::types::has_scalar_field(
                    p,
                    high,
                    *addr,
                    *size,
                    Access::INTEGER_WRITE,
                ) =>
                {
                    Use::IntegerCell
                }
                None => Use::Memory,
            };
            walk(p, high, *val, how, names);
            if frame_slot(high, *addr, *class, &p.abi).is_none() {
                walk(p, high, *addr, Use::Bits, names);
            }
        }
        Stmt::Call { target, args, ret, addr } => {
            if let CallTarget::Indirect(e) | CallTarget::TailInd(e) = target {
                walk(p, high, *e, Use::Bits, names);
            }
            let at = high.call_types.binary_search_by_key(addr, |t| t.addr).ok();
            let ty = at.map(|i| high.call_types[i]);
            for (i, &a) in args.iter().enumerate() {
                let double = ty.is_some_and(|t| i < 64 && t.doubles >> i & 1 == 1);
                walk(p, high, a, if double { Use::Float } else { Use::Bits }, names);
            }
            if let Some(v) = ret {
                let var = &high.vars[v.index()];
                let i = names.get(var_c_name(var), expr_size_of(var));
                match ty.map(|t| t.ret) {
                    Some(crate::high::CallResult::Value(ValueKind::Float, size))
                        if size == names.all[i].size =>
                    {
                        names.all[i].float += 1;
                    }
                    _ => names.all[i].never = true,
                }
            }
        }
        Stmt::Branch { cond, .. } => {
            if let Some(e) = *cond {
                walk(p, high, e, Use::Bits, names);
            }
        }
        Stmt::JumpInd { target, .. } => walk(p, high, *target, Use::Bits, names),
        Stmt::Return { .. } => {}
    }
}
