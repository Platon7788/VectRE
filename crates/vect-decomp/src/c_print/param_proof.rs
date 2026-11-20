//! Which decompiler parameter a declared PDB argument is: the one at the
//! place the PDB's calling convention puts that argument (register or stack
//! offset), never the one at the same position. A hidden return buffer
//! (an aggregate returned by value) takes a slot the prototype does not
//! list; an argument wider than a word on x86 takes two. When the place is
//! not certain — an unhandled convention, an unsure return buffer, an
//! argument of unknown size before it — the prototype binds nothing there.
use super::*;
use crate::abi::{RCX, RDX, xmm};
use crate::signature::{Param, ParamLoc};
use vect_types::{CallConv, ThisArg};

/// Where the convention puts one declared argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArgLoc {
    /// Register slot offset (`Varnode::offset` in the register space).
    Reg(u64),
    /// Frame offset above the return address, as [`ParamLoc::Stack`].
    Stack(i64),
}

/// Declared struct pointers by decompiler parameter index, and every
/// decompiler parameter the prototype speaks for (bound or not): `T_N`
/// inference is left only to the parameters the prototype does not place.
pub(super) fn declared(
    store: &TypeStore,
    proto: &Prototype,
    sig: &Signature,
    ptr: u16,
) -> (HashMap<usize, TypeId>, HashSet<usize>) {
    let mut bound = HashMap::new();
    let mut claimed = HashSet::new();
    let Some(locs) = arg_locations(store, proto, ptr) else {
        return (bound, claimed);
    };
    for (pos, (&id, loc)) in proto.params.iter().zip(locs).enumerate() {
        let Some(loc) = loc else { continue };
        let Some(q) = sig.params.iter().find(|q| at(q, loc, ptr)) else { continue };
        claimed.insert(q.index);
        // A shifted `this` points into the object, not at the class start.
        if pos == 0 && proto.this == ThisArg::Adjusted {
            continue;
        }
        if let Type::Ptr { pointee, size } = store.get(id)
            && *size == ptr
            && store.get(*pointee).aggregate().is_some_and(|a| a.size > 0)
            && q.kind == ValueKind::Int
            && q.size == ptr
        {
            bound.insert(q.index, *pointee);
        }
    }
    (bound, claimed)
}

/// A lower bound of the end (frame offset) of the last named argument's
/// incoming stack slot by the prototype ([`super::frame_use::Declared`]):
/// for a variadic one the `...` starts there; for one without, a
/// callee-cleanup purge must reach it to agree with the prototype. Win64:
/// one 8-byte slot per argument from `+8` (an aggregate wider than 8 bytes
/// goes by reference, a register argument has its home slot); x86: every
/// stack argument, rounded up to words, from `+4` (a variadic MSVC function
/// is cdecl, `this` included). An x86 argument a register may take
/// ([`x86_arg_regs`]: fastcall `ecx`, `edx`, thiscall `this` in `ecx`)
/// counts nothing, nor does a fastcall buffer pointer, nor a vector argument
/// (`__m128`, perhaps in `xmm0`-`xmm2`). A hidden return
/// buffer takes one slot when certain ([`hidden_return`]), none otherwise;
/// an argument of unknown size ([`Type::Unknown`] of size 0) takes a word:
/// the bound only gets lower, refusing more ([`super::frame_use`]
/// `va_start`), never higher than the real end.
pub(super) fn named_args_end(store: &TypeStore, proto: &Prototype, ptr: u16) -> i64 {
    let word = i64::from(ptr);
    let sret = hidden_return(store, proto) == Some(true);
    if ptr == 8 {
        let slots = i64::try_from(proto.params.len()).unwrap_or(i64::MAX);
        return slots.saturating_add(i64::from(sret)).saturating_mul(8).saturating_add(8);
    }
    // Fastcall may pass the buffer pointer in `ecx`.
    let sret = sret && proto.convention != CallConv::NearFast;
    let mut regs = x86_arg_regs(proto);
    let mut end = word + if sret { word } else { 0 };
    for &id in &proto.params {
        let ty = store.get(id);
        if regs > 0 && !x86_stack_only(ty) {
            // In a register for certain (a word) or perhaps (any other type,
            // which leaves the registers to the later words): no stack bytes.
            if x86_reg_word(ty) {
                regs -= 1;
            }
            continue;
        }
        // MSVC passes the first three vector arguments in `xmm0`-`xmm2`:
        // perhaps no stack bytes at all.
        if vector(ty) {
            continue;
        }
        let size = match ty {
            Type::Int { size, .. }
            | Type::Float { size }
            | Type::Ptr { size, .. }
            | Type::Unknown { size } => i64::from(*size),
            ty => ty.aggregate().map_or(0, |a| i64::from(a.size)),
        };
        end = end.saturating_add((size.max(1) + word - 1) / word * word);
    }
    end
}

/// An upper bound of the end (frame offset) of the last named argument's
/// incoming stack slot by a prototype without `...`
/// ([`super::frame_use::Declared`]): an escaped incoming address at or
/// above it is past every argument the prototype names. Win64: one 8-byte
/// slot per argument from `+8`, a register argument's home slot included;
/// such an argument of unknown size still takes its one slot. x86: each
/// stack argument rounded up to words from `+4`, a struct by value by its
/// size, an array as the pointer it decays to. An x86 argument counts
/// nothing only where a register takes it for certain ([`x86_arg_regs`]: a
/// word while `ecx`/`edx` remain, as [`x86`] places it); once an argument
/// that may have taken one (an aggregate, an unknown type) has passed, every
/// later one counts as pushed. A hidden return buffer counts unless
/// certainly absent ([`hidden_return`]), and under fastcall it may take
/// `ecx` too: over-counted, never under. `None` when an x86 stack
/// argument's size is not known ([`Type::Unknown`] of size 0, `void`, an
/// aggregate of size 0): no bound.
///
/// Over the real end only in the safe direction for the named arguments: an
/// address below the bound is accepted, so `g(&a)` of any named argument is
/// never refused; an escape between the real end and the bound (where a
/// register argument's place was not certain) is missed — the prototype
/// says the function has no `...`, so only a foreign body merged into its
/// CFG does that. A register argument is never counted as stack bytes
/// where its register is certain: fastcall `f(a, b, c)` ends at `+8`, not
/// `+16`.
pub(super) fn named_args_upper_end(store: &TypeStore, proto: &Prototype, ptr: u16) -> Option<i64> {
    let word = i64::from(ptr);
    let sret = hidden_return(store, proto) != Some(false);
    let mut end = word + if sret { word } else { 0 };
    if ptr == 8 {
        let slots = i64::try_from(proto.params.len()).unwrap_or(i64::MAX);
        return Some(slots.saturating_mul(8).saturating_add(end));
    }
    let mut regs = x86_arg_regs(proto);
    if sret && proto.convention == CallConv::NearFast {
        regs = regs.saturating_sub(1);
    }
    for &id in &proto.params {
        let ty = store.get(id);
        if regs > 0 && x86_reg_word(ty) {
            regs -= 1;
            continue;
        }
        let size = match ty {
            Type::Int { size, .. }
            | Type::Float { size }
            | Type::Ptr { size, .. }
            | Type::Unknown { size } => i64::from(*size),
            Type::Array { .. } => word,
            ty => ty.aggregate().map_or(0, |a| i64::from(a.size)),
        };
        if size == 0 {
            return None;
        }
        if !x86_stack_only(ty) {
            regs = 0;
        }
        end = end.saturating_add((size + word - 1) / word * word);
    }
    Some(end)
}

/// x86: how many leading word arguments the convention passes in
/// registers — fastcall two (`ecx`, `edx`), thiscall `this` (`ecx`), none
/// otherwise (cdecl, stdcall; vectorcall and the rest counted as pushed).
/// None for a variadic function: MSVC makes it cdecl, `this` pushed too.
fn x86_arg_regs(proto: &Prototype) -> usize {
    if proto.variadic {
        return 0;
    }
    match proto.convention {
        CallConv::NearFast => 2,
        CallConv::ThisCall if proto.this != ThisArg::None => 1,
        _ => 0,
    }
}

/// An x86 argument a register of [`x86_arg_regs`] takes while one remains:
/// an integer or a pointer of at most a word.
fn x86_reg_word(ty: &Type) -> bool {
    matches!(ty, Type::Int { size: 1..=4, .. } | Type::Ptr { size: 4, .. })
}

/// An x86 argument pushed even while a register remains: an 8-byte integer
/// or a float. Any other type that is no word may have taken one ([`x86`]).
fn x86_stack_only(ty: &Type) -> bool {
    matches!(ty, Type::Int { size: 8, .. } | Type::Float { .. })
}

/// Whether decompiler parameter `q` lives at `loc`. A Win64 home slot
/// (`8 + 8k`) holds register argument `k`, as [`Abi::stack_arg_index`] says.
fn at(q: &Param, loc: ArgLoc, ptr: u16) -> bool {
    match (q.loc, loc) {
        (ParamLoc::Reg(v), ArgLoc::Reg(offset)) => {
            v.space == vect_ir::Space::Register && v.offset == offset
        }
        (ParamLoc::Stack { offset }, ArgLoc::Stack(o)) => offset == o,
        (ParamLoc::Stack { offset }, ArgLoc::Reg(o))
            if ptr == 8 && (8..40).contains(&offset) && offset % 8 == 0 =>
        {
            let k = ((offset - 8) / 8) as usize;
            Abi::for_bits(64).int_args[k].offset == o || xmm(k as u8).offset == o
        }
        _ => false,
    }
}

/// Whether the function returns through a hidden buffer pointer:
/// `Some(true)` yes, `Some(false)` no, `None` not certain. MSVC returns an
/// aggregate in registers only when it is 1, 2, 4 or 8 bytes and C-like
/// ([`Prototype::ret_pod`]) from a free function; `cxxreturnudt` says it is
/// not. Not certain: an unrecorded return type (`T_NOTYPE`), an aggregate
/// of unknown size (an unresolved forward declaration), a vector type
/// (`__m128`, returned in `xmm0`), a member function's small aggregate.
fn hidden_return(store: &TypeStore, proto: &Prototype) -> Option<bool> {
    let ret = proto.ret?;
    match store.get(ret) {
        Type::Void | Type::Int { .. } | Type::Ptr { .. } | Type::Float { .. } => Some(false),
        ty => {
            let size = ty.aggregate()?.size;
            if size == 0 || vector(ty) {
                None
            } else if proto.cxx_return_udt || !matches!(size, 1 | 2 | 4 | 8) {
                Some(true)
            } else if proto.this == ThisArg::None && proto.ret_pod {
                Some(false)
            } else {
                None
            }
        }
    }
}

/// An MSVC vector type (`__m64`, `__m128`, `__m128i`, `__m256d`, ...): its
/// TPI record is an intrinsic aggregate, kept in a vector register.
fn vector(ty: &Type) -> bool {
    ty.aggregate().is_some_and(|a| a.name.starts_with("__m"))
}

/// The place of each declared argument, in order. `None` as a whole: the
/// convention is not handled or the return buffer is not certain; `None`
/// for one argument: its place is not known (an argument before it has no
/// known size).
fn arg_locations(store: &TypeStore, proto: &Prototype, ptr: u16) -> Option<Vec<Option<ArgLoc>>> {
    let sret = hidden_return(store, proto)?;
    // The buffer pointer comes after `this` (MSVC), else first.
    let sret_at = usize::from(proto.this != ThisArg::None);
    if ptr == 8 {
        return win64(store, proto, sret.then_some(sret_at));
    }
    x86(store, proto, sret.then_some(sret_at))
}

/// Win64: every argument is one slot; slot `k < 4` is `rcx rdx r8 r9` or
/// `xmm{k}` for a floating value, the rest on the stack from `+40`.
fn win64(store: &TypeStore, proto: &Prototype, sret: Option<usize>) -> Option<Vec<Option<ArgLoc>>> {
    if !matches!(
        proto.convention,
        CallConv::NearC | CallConv::NearStd | CallConv::NearFast | CallConv::ThisCall
    ) {
        return None;
    }
    let ints = Abi::for_bits(64).int_args;
    let mut slot = 0usize;
    let mut out = Vec::with_capacity(proto.params.len());
    for (pos, &id) in proto.params.iter().enumerate() {
        if sret == Some(pos) {
            slot += 1;
        }
        let loc = match (slot, store.get(id)) {
            (k @ 0..4, Type::Float { .. }) => ArgLoc::Reg(xmm(k as u8).offset),
            (k @ 0..4, _) => ArgLoc::Reg(ints[k].offset),
            (k, _) => ArgLoc::Stack(40 + 8 * (k as i64 - 4)),
        };
        out.push(Some(loc));
        slot += 1;
    }
    Some(out)
}

/// x86: cdecl/stdcall push every argument, rounded up to words, from `+4`;
/// thiscall passes `this` in `ecx` (unless variadic); fastcall (likewise) the first two integer
/// arguments of at most a word in `ecx`, `edx`. A vector argument
/// (`__m128`, passed in `xmm0`-`xmm2`) has no known stack size; while
/// fastcall registers remain, an argument of unknown type may be in one.
fn x86(store: &TypeStore, proto: &Prototype, sret: Option<usize>) -> Option<Vec<Option<ArgLoc>>> {
    let mut regs: &[u64] = match proto.convention {
        CallConv::NearC | CallConv::NearStd => &[],
        // A variadic function is cdecl: `this` pushed ([`x86_arg_regs`]).
        CallConv::ThisCall | CallConv::NearFast if proto.variadic => &[],
        CallConv::ThisCall if proto.this != ThisArg::None => &[RCX.offset],
        // Where fastcall puts the buffer pointer is not certain here.
        CallConv::NearFast if sret.is_none() => &[RCX.offset, RDX.offset],
        _ => return None,
    };
    let mut offset = 4i64;
    let mut known = true;
    let mut out = Vec::with_capacity(proto.params.len());
    for (pos, &id) in proto.params.iter().enumerate() {
        if sret == Some(pos) {
            offset += 4;
        }
        let ty = store.get(id);
        let word = x86_reg_word(ty);
        if let Some((&reg, rest)) = regs.split_first() {
            if word {
                regs = rest;
                out.push(known.then_some(ArgLoc::Reg(reg)));
                continue;
            }
            // `ecx` for `this` is taken first; an aggregate while fastcall
            // registers remain is not certain.
            if ty.aggregate().is_some() {
                return None;
            }
            // Past here only an 8-byte integer or a float has a stack size;
            // any other type (unknown) may have taken a register, so
            // `known` falls below and no later register is placed either.
        }
        let size = match ty {
            Type::Int { size, .. } | Type::Float { size } | Type::Ptr { size, .. }
                if matches!(size, 1 | 2 | 4 | 8) =>
            {
                Some(i64::from(*size).max(4))
            }
            ty if vector(ty) => None,
            ty => ty.aggregate().map(|a| i64::from(a.size.div_ceil(4)) * 4).filter(|&s| s > 0),
        };
        out.push(known.then_some(ArgLoc::Stack(offset)));
        match size {
            Some(size) => offset += size,
            None => known = false,
        }
    }
    Some(out)
}

/// A declared struct type on a parameter the body reassigns would print
/// `a0 = <integer>` against a struct pointer: such a parameter keeps its
/// integer type. Runs after out-of-SSA, on the printed variables.
///
/// A stack parameter is also reassigned when anything writes its argument
/// slot (`p += 8` through `[ebp+8]` at `/Od`, a spill into a dead argument
/// slot at `/O2`), or a callee may (the slot's address leaves in a call):
/// the decompiler names every full read of the slot as the parameter. A
/// Win64 register parameter stays in its register, but a reload of its home
/// slot so written is no longer it: the slot leaves the shape hints — unless
/// every write keeps a pointer to the same struct there
/// ([`holds_own_struct`]).
pub(super) fn drop_redefined(p: &mut Printer, high: &HighFunc, prologue: &[Stmt], sig: &Signature) {
    if p.param_ty.is_empty() {
        return;
    }
    let index_of = |v: VarId| match high.vars[v.index()].origin {
        VarOrigin::Param { index } => Some(index),
        _ => None,
    };
    let mut redefined = HashSet::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                let Some(k) = index_of(*dst) else { continue };
                let same = matches!(high.expr(*src), ExprKind::Var(v) if index_of(*v) == Some(k));
                if !same {
                    redefined.insert(k);
                }
            }
            Stmt::Call { ret: Some(dst), .. } => redefined.extend(index_of(*dst)),
            _ => {}
        }
    }
    let untouched =
        super::param_copies::untouched_arg_slots(high, prologue, &p.abi, sig, &p.frame.escaped);
    for q in &sig.params {
        if !p.param_ty.contains_key(&q.index) {
            continue;
        }
        match q.loc {
            ParamLoc::Stack { offset } if !untouched(offset) => {
                redefined.insert(q.index);
            }
            ParamLoc::Reg(_) => {
                let home = (8..40)
                    .step_by(8)
                    .find(|&o| super::frame_slots::param_index_at(o, &p.abi, sig) == Some(q.index));
                let typed = |o: i64| {
                    !redefined.contains(&q.index) && holds_own_struct(p, high, prologue, o, q.index)
                };
                if let Some(home) = home.filter(|&o| !untouched(o) && !typed(o)) {
                    p.param_alias.forget_frame_hint(home, i64::from(p.abi.ptr));
                }
            }
            ParamLoc::Stack { .. } => {}
        }
    }
    p.param_ty.retain(|k, _| !redefined.contains(k));
}

/// Every write of the Win64 home slot `[home, home + ptr)` of register
/// parameter `index` stores a pointer to the parameter's own declared struct
/// `S`: the parameter itself (`mov [rsp+8], rcx`), or a field of type `S *`
/// read through the parameter or through that slot (`p = p->next`). By
/// induction the slot then always holds an `S *` (or garbage before the
/// first write, as an untouched slot does): its shape hint stays. No escaped
/// frame address may reach the slot ([`super::frame_use::Escaped::reaches`]:
/// the slot lies in an escaped object, or some escape has no proven offset),
/// no store may go to a computed frame address (`[rsp+rax*8+8]`, a select:
/// [`super::frame_use::may_point_into_frame`]), and no
/// other store may overlap the slot.
///
/// `S` must be a struct, and a link field `S *` at `c` counts only if no
/// other member overlaps `[c, c + ptr)` (a flattened anonymous union could
/// put a non-pointer there).
fn holds_own_struct(
    p: &Printer,
    high: &HighFunc,
    prologue: &[Stmt],
    home: i64,
    index: usize,
) -> bool {
    let (Some(store), Some(&sid)) = (p.types, p.param_ty.get(&index)) else { return false };
    let Some(aggregate) = store.get(sid).aggregate() else { return false };
    if aggregate.kind != vect_types::AggregateKind::Struct {
        return false;
    }
    let abi = &p.abi;
    let ptr = i64::from(abi.ptr);
    let fields = aggregate.fields;
    // No other member overlaps `[f.offset, f.offset + ptr)`; a member of
    // unknown size may.
    let alone = |i: usize| {
        let c = u64::from(fields[i].offset);
        fields.iter().enumerate().filter(|&(j, _)| j != i).all(|(_, g)| {
            let size = super::type_layout::scalar_size(store, g.ty);
            let o = u64::from(g.offset);
            size.is_some_and(|n| o + u64::from(n) <= c || c + u64::from(abi.ptr) <= o)
        })
    };
    let links: HashSet<u32> = fields
        .iter()
        .enumerate()
        .filter(|&(i, f)| {
            matches!(*store.get(f.ty), Type::Ptr { pointee, size }
                if pointee == sid && size == abi.ptr)
                && alone(i)
        })
        .map(|(_, f)| f.offset)
        .collect();
    if links.is_empty() {
        return false;
    }
    let is_param = |e: ExprId| match *high.expr(e) {
        ExprKind::Var(v) => high.vars[v.index()].origin == VarOrigin::Param { index },
        _ => false,
    };
    let is_slot = |e: ExprId| {
        matches!(*high.expr(e), ExprKind::Load { class: AliasClass::Frame { offset }, size, .. }
            if offset == home && size == abi.ptr)
    };
    let base = |e: ExprId| is_param(e) || is_slot(e);
    let link = |val: ExprId| {
        let ExprKind::Load { addr, size, .. } = *high.expr(val) else { return false };
        if size != abi.ptr {
            return false;
        }
        match high.expr(addr) {
            _ if base(addr) => links.contains(&0),
            ExprKind::Op { code: OpCode::IntAdd, args, size }
                if args.len() == 2 && *size == abi.ptr =>
            {
                let (b, c) = if base(args[0]) { (args[0], args[1]) } else { (args[1], args[0]) };
                base(b)
                    && matches!(*high.expr(c), ExprKind::Const { value, size: cs }
                        if cs == abi.ptr && u32::try_from(value).is_ok_and(|o| links.contains(&o)))
            }
            _ => false,
        }
    };
    if p.frame.escaped.reaches(home, ptr) {
        return false;
    }
    let defs = super::frame_use::single_defs(high, prologue);
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        let Stmt::Store { addr, size, class, val, .. } = s else { continue };
        match frame_slot(high, *addr, *class, abi) {
            Some(off) if off < home + ptr && home < off + i64::from(*size) => {
                if off != home || i64::from(*size) != ptr || !(is_param(*val) || link(*val)) {
                    return false;
                }
            }
            Some(_) => {}
            None if super::frame_use::may_point_into_frame(high, abi, &defs, *addr) => {
                return false;
            }
            None => {}
        }
    }
    true
}

#[cfg(test)]
mod tests;
