//! The functions the text calls: a prototype of each above the function, and
//! every value that crosses a call converted to it.
//!
//! A call of an undeclared function is `int f()` to C11 and an error in C23.
//! `T f();` is no way out: in C23 it takes no arguments. So the prototype is
//! whole. Its parameters are what the calls of the text pass, its result is
//! what the callee returns ([`crate::high::CallType`]).
use super::convention::{CALL, Convention, declare_call};
use super::*;
use crate::high::{CallResult, Passing};
use vect_ir::ImageHashMap;

/// How a value is passed: an integer of a machine word (or of eight bytes on
/// x86), a `double` whose bits the text holds in a `uint64_t`, a pointer to a
/// declared struct, or the `void *` of `memcpy` and `memset`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Word(u16),
    Float(u16),
    Struct(TypeId),
    Memory,
    ConstMemory,
}

/// What a function returns in C.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Returns {
    #[default]
    Void,
    Int(u16),
    Float(u16),
    Memory,
}

/// A function as C sees it: at one call, or declared for all of them.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Callee {
    ret: Returns,
    params: Vec<Pass>,
    variadic: bool,
    convention: Convention,
    /// Nothing shows the convention ([`Passing::guessed`]).
    guessed: bool,
}

/// One call of the text: its arguments and the variable its result goes to
/// (`None` — nobody reads it).
#[derive(Clone, Copy)]
pub(super) struct Call<'a> {
    pub target: &'a CallTarget,
    pub args: &'a [ExprId],
    pub ret: Option<VarId>,
    pub addr: u64,
}

/// A call as its place in the text sees the callee.
struct Site {
    target: CallTarget,
    callee: Callee,
    /// Raw bridge, and whether it also takes the bits of a typed lvalue.
    raw_bridge: Option<bool>,
}

/// C library functions the text's own helpers use. Called by name they keep
/// the library's types.
const LIBRARY: &[&str] = &["memcpy", "memset"];

/// Functions the compiler's own `<stdint.h>` declares (MSVC `vcruntime.h`).
const PREDECLARED: &[&str] =
    &["__report_gsfailure", "__security_check_cookie", "__security_init_cookie"];

impl Callee {
    fn raw_double_layout(&self) -> bool {
        self.ret == Returns::Float(8)
            && self.convention == Convention::C
            && !self.variadic
            && !self.guessed
            && matches!(self.params.as_slice(), [Pass::Float(8)] | [Pass::Float(8), Pass::Float(8)])
    }
    fn library(name: &str, ptr: u16) -> Callee {
        let second = if name == "memset" { Pass::Word(4) } else { Pass::ConstMemory };
        let params = vec![Pass::Memory, second, Pass::Word(ptr)];
        Callee { ret: Returns::Memory, params, ..Callee::default() }
    }

    /// The function itself, as [`emit_header`] prints it.
    fn own(p: &Printer, sig: &Signature) -> Callee {
        let pass = |q: &crate::signature::Param| match p.param_ty.get(&q.index) {
            _ if fp::float_param(p, q) => Pass::Float(q.size),
            Some(&t) => Pass::Struct(t),
            None => Pass::Word(if q.size > p.abi.ptr { 8 } else { p.abi.ptr }),
        };
        let params = sig.params.iter().map(pass).collect();
        let ret = sig.ret.map_or(Returns::Void, |r| returns(r.kind, r.size));
        Callee::passing(ret, params, Passing::of(&p.abi, sig))
    }

    /// What `call` passes and takes back.
    fn at(p: &Printer, high: &HighFunc, call: Call) -> Callee {
        let at = high.call_types.binary_search_by_key(&call.addr, |t| t.addr).ok();
        let ty = at.map(|i| high.call_types[i]);
        let ret = match ty.map_or(CallResult::Unknown, |t| t.ret) {
            CallResult::Void => Returns::Void,
            CallResult::Value(kind, size) => returns(kind, size),
            // Nobody knows the callee: it returns what this call uses.
            CallResult::Unknown if call.target.is_tail() => p.own_returns,
            CallResult::Unknown => call.ret.map_or(Returns::Void, |v| {
                returns(ValueKind::Int, hint_size(high.vars[v.index()].hint))
            }),
        };
        let double = |i: usize| ty.is_some_and(|t| i < 64 && t.doubles >> i & 1 == 1);
        let pass = |(i, &e): (usize, &ExprId)| match struct_param(p, high, e) {
            _ if double(i) && expr_size(high, e) == 4 => Pass::Float(4),
            _ if double(i) => Pass::Float(8),
            Some(t) => Pass::Struct(t),
            None => Pass::Word(if expr_size(high, e) > p.abi.ptr { 8 } else { p.abi.ptr }),
        };
        let params = call.args.iter().enumerate().map(pass).collect();
        Callee::passing(ret, params, ty.map(|t| t.passing).unwrap_or_default())
    }

    fn passing(ret: Returns, params: Vec<Pass>, passing: Passing) -> Callee {
        let stack = params.iter().skip(usize::from(passing.ecx_edx));
        let bytes = stack.map(|q| q.size()).sum();
        let convention = Convention::of(passing, bytes);
        Callee { ret, params, variadic: false, convention, guessed: passing.guessed }
    }

    /// One prototype for every call of a function. Calls that disagree after
    /// some parameter make it variadic there (`lua_pushfstring(L, fmt, ...)`).
    /// Those that disagree from the start keep the longest list, and the rest
    /// go through a pointer of their own type ([`Callee::accepts`]).
    fn all(calls: &[Callee], ptr: u16) -> Callee {
        let ret = calls.iter().map(|c| c.ret).max().unwrap_or_default();
        let longest = calls.iter().map(|c| &c.params[..]).max_by_key(|q| q.len());
        let longest = longest.unwrap_or_default();
        let known = calls.iter().find(|c| !c.guessed).or(calls.first());
        let (convention, guessed) = known.map_or_default(|c| (c.convention, c.guessed));
        let one = |params, variadic| Callee { ret, params, variadic, convention, guessed };
        let shared = |i: usize| {
            let mut common = longest[i];
            for call in calls {
                match *call.params.get(i)? {
                    q if q == common => {}
                    q if q.is_word(ptr) && common.is_word(ptr) => common = Pass::Word(ptr),
                    _ => return None,
                }
            }
            Some(common)
        };
        let params: Vec<Pass> = (0..longest.len()).map_while(shared).collect();
        let variadic = params.len() < longest.len();
        if params.is_empty() || (variadic && convention != Convention::C) {
            return one(longest.to_vec(), false);
        }
        one(params, variadic)
    }

    /// Whether a call like `site` can be written with this prototype.
    fn accepts(&self, site: &Callee, ptr: u16) -> bool {
        let count = site.params.len();
        let counts = count == self.params.len() || (self.variadic && count > self.params.len());
        let value = site.ret == Returns::Void || self.ret != Returns::Void;
        counts
            && value
            && (site.guessed || site.convention == self.convention)
            && self.params.iter().zip(&site.params).all(|(&to, &from)| match (to, from) {
                // `memset`'s `int`: the low bytes of the word.
                (Pass::Word(4), from) => from.is_word(ptr),
                (to, from) => to == from || (to.is_word(ptr) && from.is_word(ptr)),
            })
    }

    /// The parameters of its declaration.
    fn params(&self, p: &Printer) -> String {
        let mut params: Vec<String> = self.params.iter().map(|q| q.name(p)).collect();
        if self.convention == Convention::Thiscall {
            params.insert(1, "uint32_t".to_owned());
        }
        if self.variadic {
            params.push("...".to_owned());
        } else if params.is_empty() {
            params.push("void".to_owned());
        }
        params.join(", ")
    }

    /// Declare `name` and, when C cannot call it, the function that does.
    fn declare(&self, p: &mut Printer, name: &str, symbol: Symbol) {
        match self.convention {
            Convention::Machine(passing) if p.abi.bits == 32 => {
                p.write("void ");
                p.write_symbol(name, symbol);
                p.write("(void);\n");
                self.declare_call(p, name, passing);
            }
            convention => {
                let params = self.params(p);
                p.write(&format!("{}{}", self.ret.prefix(), convention.keyword()));
                p.write_symbol(name, symbol);
                p.write(&format!("({params});\n"));
            }
        }
    }

    fn declare_call(&self, p: &mut Printer, name: &str, passing: Passing) {
        let param = |(i, q): (usize, &Pass)| format!("{} a{i}", q.name(p));
        let params: Vec<String> = self.params.iter().enumerate().map(param).collect();
        let sizes: Vec<u32> = self.params.iter().map(|q| q.size()).collect();
        let before = self.ret.prefix();
        declare_call(p, name, passing, &sizes, before, &params.join(", "));
    }
}

impl Pass {
    fn name(self, p: &Printer) -> String {
        match self {
            Pass::Word(size) => int_name(false, size).to_owned(),
            Pass::Float(4) => "float".to_owned(),
            Pass::Float(_) => "double".to_owned(),
            Pass::Struct(t) => struct_ptr_ty(p, t),
            Pass::Memory => "void *".to_owned(),
            Pass::ConstMemory => "const void *".to_owned(),
        }
    }

    /// Bytes on an x86 stack.
    fn size(self) -> u32 {
        match self {
            Pass::Word(8) | Pass::Float(8) => 8,
            _ => 4,
        }
    }

    /// Passed as an integer of pointer width, whatever C calls its type.
    fn is_word(self, ptr: u16) -> bool {
        match self {
            Pass::Word(size) => size == ptr,
            Pass::Float(_) => false,
            Pass::Struct(_) | Pass::Memory | Pass::ConstMemory => true,
        }
    }
}

impl Returns {
    fn prefix(self) -> &'static str {
        match self {
            Returns::Void => "void ",
            Returns::Int(1) => "uint8_t ",
            Returns::Int(2) => "uint16_t ",
            Returns::Int(4) => "uint32_t ",
            Returns::Int(_) => "uint64_t ",
            Returns::Float(4) => "float ",
            Returns::Float(_) => "double ",
            Returns::Memory => "void *",
        }
    }
}

fn returns(kind: ValueKind, size: u16) -> Returns {
    match kind {
        ValueKind::Int => Returns::Int(ctype::norm(size)),
        ValueKind::Float => Returns::Float(if size == 4 { 4 } else { 8 }),
    }
}

fn hint_size(hint: TypeHint) -> u16 {
    match hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

/// The struct type of the parameter `e` is, when it prints by its name.
fn struct_param(p: &Printer, high: &HighFunc, e: ExprId) -> Option<TypeId> {
    if stack_address(high, e, &p.abi).is_some() {
        return None;
    }
    let index = match high.expr(e) {
        ExprKind::Var(v) => declared_param(p, high, *v)?,
        ExprKind::Op { code: OpCode::Copy, args, .. } => return struct_param(p, high, args[0]),
        ExprKind::Load { addr, class, .. } => {
            let offset = frame_slot(high, *addr, *class, &p.abi)?;
            *p.frame.params.get(&offset).filter(|_| !p.frame.memory.backed(offset))?
        }
        _ => return None,
    };
    p.param_ty.get(&index).copied()
}

/// The C name a call uses, if its target has one.
fn name_of(p: &Printer, high: &HighFunc, target: &CallTarget) -> Option<(String, Symbol)> {
    match *target {
        CallTarget::Direct(a) | CallTarget::Tail(a) => Some((p.func_name(a), Symbol::Function(a))),
        CallTarget::Indirect(e) | CallTarget::TailInd(e) => {
            let (slot, name) = p.import_name(high, e)?;
            let name = crate::c_function_name(name).unwrap_or_else(|| format!("imp_{slot:X}"));
            Some((name, Symbol::Import(slot)))
        }
    }
}

/// Declare a C library function the text's own helpers use, once.
pub(super) fn declare_library(p: &mut Printer, name: &'static str) {
    if p.libc.insert(name) {
        p.write(match name {
            "memset" => "void *memset(void *, int, uintptr_t);\n",
            _ => "void *memcpy(void *, const void *, uintptr_t);\n",
        });
    }
}

/// Declare every function the text calls, in the order of the calls.
pub(super) fn declare(p: &mut Printer, high: &HighFunc, st: &Structured, sig: &Signature) {
    let own = Callee::own(p, sig);
    p.own_returns = own.ret;
    let sites = calls_of(p, high, st);
    let itself = Symbol::Function(p.func_addr);
    let mut calls: ImageHashMap<Symbol, Vec<Callee>> = ImageHashMap::default();
    // A name belongs to the first symbol that has it.
    let mut owners = ImageHashMap::from_iter([(p.func_name(p.func_addr), itself)]);
    let mut order: Vec<(String, Symbol)> = Vec::new();
    let mut raw = ImageHashMap::default();
    for site in sites {
        let Some((mut name, symbol)) = name_of(p, high, &site.target) else { continue };
        if let Some(by_address) = site.raw_bridge {
            let (_, needs_address) = raw.entry(symbol).or_insert_with(|| (name.clone(), false));
            *needs_address |= by_address;
        }
        let of = calls.entry(symbol).or_insert_with(|| {
            if *owners.entry(name.clone()).or_insert(symbol) != symbol {
                let (Symbol::Function(at) | Symbol::Import(at)) = symbol;
                name = format!("{name}_{at:X}");
            }
            order.push((name, symbol));
            Vec::new()
        });
        // Beyond the limit a call goes through a pointer of its own type.
        if of.len() < 64 && !of.contains(&site.callee) {
            of.push(site.callee);
        }
    }
    p.own_convention = own.convention;
    if let Convention::Machine(passing) = own.convention {
        convention::declare_entries(p, sig, passing);
        if calls.contains_key(&itself) && p.abi.bits == 32 {
            emit_prototype(p, high, sig, p.func_addr);
            p.write(";\n");
            own.declare_call(p, &p.func_name(p.func_addr), passing);
        }
    }
    let mut address_bits_declared = false;
    for (name, symbol) in order.into_iter().filter(|(_, symbol)| *symbol != itself) {
        let callee = match LIBRARY.iter().find(|n| **n == name) {
            Some(libc) => {
                declare_library(p, libc);
                Callee::library(libc, p.abi.ptr)
            }
            None => {
                let callee = Callee::all(&calls[&symbol], p.abi.ptr);
                if let Some((raw_target, by_address)) = raw.get(&symbol)
                    && callee.raw_double_layout()
                {
                    let (kind, at) = match symbol {
                        Symbol::Import(at) => ('I', at),
                        Symbol::Function(at) => ('F', at),
                    };
                    let wrapper = format!("__vect_pe32_raw_{kind}{at:X}");
                    let cell = format!("__vect_pe32_call_target_{kind}{at:X}");
                    if raw_target != &name
                        || owners.contains_key(&wrapper)
                        || owners.contains_key(&cell)
                        || (*by_address && owners.contains_key(abi_tail::ADDRESS_BITS))
                    {
                        semantic::refuse(p, "C emission: a symbol shadows the PE32 double bridge");
                        callee.declare(p, &name, symbol);
                    } else {
                        if *by_address && !address_bits_declared {
                            declare_library(p, "memcpy");
                            abi_tail::declare_address_bits(p);
                            address_bits_declared = true;
                        }
                        abi_tail::raw_bridge(
                            p,
                            &name,
                            symbol,
                            callee.params.len(),
                            &wrapper,
                            &cell,
                        );
                        p.raw_bridges.insert(symbol, wrapper);
                    }
                } else if !PREDECLARED.contains(&name.as_str()) {
                    p.name_comment(symbol);
                    callee.declare(p, &name, symbol);
                }
                callee
            }
        };
        p.callees.insert(symbol, (name, callee));
    }
    p.callees.insert(itself, (p.func_name(p.func_addr), own));
}

fn proved_double_call(p: &Printer, high: &HighFunc, call: Call, site: &Callee) -> bool {
    let Some(&(target, arity)) = p.raw_double_calls.and_then(|m| m.get(&call.addr)) else {
        return false;
    };
    p.abi.bits == 32
        && !call.target.is_tail()
        && site.raw_double_layout()
        && call.args.len() == arity
        && name_of(p, high, call.target).is_some_and(|(_, symbol)| target == symbol)
        && call.args.iter().all(|&e| expr_size(high, e) == 8)
}

fn raw_bridge_kind(p: &Printer, high: &HighFunc, call: Call, site: &Callee) -> Option<bool> {
    if !proved_double_call(p, high, call, site) {
        return None;
    }
    let (mut raw, mut by_address) = (false, false);
    for &e in call.args {
        if fp::is_value(p, high, e, 8) {
            fp::double_lvalue(p, high, e)?;
            by_address = true;
        } else {
            raw = true;
        }
    }
    raw.then_some(by_address)
}

/// Every call the tree prints.
fn calls_of(p: &Printer, high: &HighFunc, st: &Structured) -> Vec<Site> {
    let mut out = Vec::new();
    let Some(root) = st.root else { return out };
    for id in regions_preorder(st, root) {
        match *st.region(id) {
            Region::Leaf(block) => {
                for stmt in high.block(block).into_iter().flat_map(|b| &b.stmts) {
                    let Stmt::Call { target, args, ret, addr } = stmt else { continue };
                    let ret = ret.filter(|v| !p.unread_rets.contains(v));
                    let call = Call { target, args, ret, addr: *addr };
                    let callee = Callee::at(p, high, call);
                    let raw_bridge = raw_bridge_kind(p, high, call, &callee);
                    out.push(Site { target: target.clone(), callee, raw_bridge });
                }
            }
            // A jump out of the function nobody knows the arguments of.
            Region::JumpInd { target } if p.tail_jumps.contains(&target) => {
                let leaf = p.ret_blocks.get(&id).and_then(|b| high.block(*b));
                if !leaf.is_some_and(control::ends_in_tail_call) {
                    let callee = Callee { ret: p.own_returns, ..Callee::default() };
                    out.push(Site {
                        target: CallTarget::TailInd(target),
                        callee,
                        raw_bridge: None,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// `callee(args)`, every value as the callee's prototype takes it.
pub(super) fn emit(p: &mut Printer, high: &HighFunc, call: Call) {
    let site = Callee::at(p, high, call);
    let mut named = name_of(p, high, call.target);
    let declared = named.as_mut().and_then(|(name, symbol)| {
        let (own_name, callee) = p.callees.get(symbol)?;
        name.clone_from(own_name);
        Some(callee)
    });
    let declared = declared.filter(|c| c.accepts(&site, p.abi.ptr)).cloned();
    let cast = declared.is_none();
    let callee = declared.unwrap_or_else(|| site.clone());
    let needs_bridge = raw_bridge_kind(p, high, call, &site).is_some();
    let bridge = if needs_bridge && !cast && site == callee {
        named.as_ref().and_then(|(_, symbol)| p.raw_bridges.get(symbol)).cloned()
    } else {
        None
    };
    if needs_bridge && bridge.is_none() {
        semantic::refuse(p, "C emission: the raw PE32 double call has no matching bridge");
    } else if !needs_bridge
        && proved_double_call(p, high, call, &site)
        && call.args.iter().any(|&e| !fp::is_value(p, high, e, 8))
    {
        semantic::refuse(
            p,
            "C emission: mixed raw and floating PE32 arguments lack a bit-transparent transfer",
        );
    }
    if call.target.is_tail()
        && let (Returns::Float(a), Returns::Float(b)) = (callee.ret, p.own_returns)
        && a != b
    {
        semantic::refuse(p, "C emission: a tail call returns a floating value of another width");
    }
    // A floating result is its bits where its variable is an integer.
    let float = call.ret.and_then(|v| p.floats.get(&var_c_name(&high.vars[v.index()])));
    let to_bits = match callee.ret {
        Returns::Float(size) if float == Some(&size) => "",
        Returns::Float(4) if call.ret.is_some() => "__vect_f32_to_bits(",
        Returns::Float(_) if call.ret.is_some() => "__vect_f64_to_bits(",
        _ => "",
    };
    p.write(to_bits);
    if callee.ret == Returns::Memory
        && (call.ret.is_some() || (call.target.is_tail() && p.ret_ty.is_some()))
    {
        p.write(&format!("({})", tname(&p.abi, false, p.abi.ptr)));
    }
    if site.guessed && (callee.guessed || cast) {
        semantic::refuse(p, "C emission: nothing shows who frees the arguments of a call");
    }
    // Through a pointer the function in between is an ordinary one.
    let machine = matches!(callee.convention, Convention::Machine(_));
    if cast {
        let (ret, keyword) = (callee.ret.prefix(), callee.convention.keyword());
        let params = callee.params(p);
        p.write(&format!("(({ret}({keyword}*)({params}))"));
    }
    if machine && (named.is_none() || p.abi.bits == 64) {
        semantic::refuse(p, "C emission: a call passes an argument in a register C cannot name");
    } else if machine && cast {
        // C1: the `__vect_call_` function exists only for a declaration of
        // this very shape; a call of another shape through it, or through a
        // cast of it, calls nothing that was declared. One of the two is
        // wrong, and the text cannot say which.
        semantic::refuse(p, "C emission: the call and the callee's signature disagree");
    } else if machine {
        p.write(CALL);
    }
    if let Some(bridge) = bridge.as_deref() {
        p.write(bridge);
    } else if let Some((name, symbol)) = named {
        p.write_symbol(&name, symbol);
    } else if let CallTarget::Indirect(e) | CallTarget::TailInd(e) = *call.target {
        emit_wrapped(p, high, e);
    }
    p.write(if cast { ")(" } else { "(" });
    for (i, &arg) in call.args.iter().enumerate() {
        if i > 0 {
            p.write(", ");
        }
        if bridge.is_some() {
            if let Some(lvalue) = fp::double_lvalue(p, high, arg) {
                p.write(&format!("{}(&{lvalue})", abi_tail::ADDRESS_BITS));
            } else {
                emit_top(p, high, arg);
            }
        } else {
            emit_arg(p, high, arg, callee.params.get(i).copied(), site.params[i]);
        }
        if i == 0 && callee.convention == Convention::Thiscall {
            p.write(", 0");
        }
        // Адрес локала уходит в вызов: по пометке проверка считает байты
        // `[d, верх)` массива определёнными после вызова
        // (`c_check::parse::frame_memory`, CS-0).
        if stack_address(high, arg, &p.abi).is_some() {
            let written = high.callee_writes.iter().find(|w| (w.0, w.1) == (call.addr, i));
            let note = match written {
                Some(&(.., n)) => format!(" {}{n} bytes */", crate::c_check::WRITTEN_BY_CALLEE),
                None => " /* may be written by callee */".to_owned(),
            };
            p.write(&note);
        }
    }
    p.write(if to_bits.is_empty() { ")" } else { "))" });
}

/// A word the prototype converts: a zero extension at its top is that
/// conversion, when the extended text has the unsigned type of its value.
fn emit_word(p: &mut Printer, high: &HighFunc, arg: ExprId) {
    let ExprKind::Op { code: OpCode::IntZExt, args, size } = high.expr(arg) else {
        return emit_top(p, high, arg);
    };
    let [value] = args[..] else { return emit_top(p, high, arg) };
    let m = p.mark();
    emit_top(p, high, value);
    let constant = matches!(high.expr(value), ExprKind::Const { .. });
    let converts = match p.last_out.0 {
        CTy::U(n) => n <= expr_size(high, value),
        CTy::I(_) => constant,
        CTy::Unknown => false,
    };
    if !converts {
        p.insert_at(m, &format!("({})(", tname(&p.abi, false, *size)));
        p.write(")");
    }
}

/// An argument for a parameter `to` (`None` — behind the `...`).
fn emit_arg(p: &mut Printer, high: &HighFunc, arg: ExprId, to: Option<Pass>, from: Pass) {
    let whole = |p: &mut Printer| {
        p.call_arg = true;
        emit_top(p, high, arg);
        p.call_arg = false;
    };
    match to.unwrap_or(from) {
        Pass::Float(size) => fp::emit_arg(p, high, arg, size),
        to @ Pass::Struct(_) if to == from => whole(p),
        Pass::Struct(t) => {
            p.write(&format!("({})", struct_ptr_ty(p, t)));
            emit_wrapped(p, high, arg);
        }
        Pass::Memory | Pass::ConstMemory => match stack_address(high, arg, &p.abi) {
            Some(k) => emit_object_address(p, k),
            None if matches!(from, Pass::Struct(_)) => whole(p),
            None => {
                p.write("(void *)");
                emit_wrapped(p, high, arg);
            }
        },
        Pass::Word(_) if to.is_some() => emit_word(p, high, arg),
        // No prototype converts it: the value itself must have the width.
        Pass::Word(size) => {
            let m = p.mark();
            emit_top(p, high, arg);
            let (ty, shape) = p.last_out;
            let fits = match ty {
                CTy::U(n) | CTy::I(n) => n == size || (n < size && size == 4),
                CTy::Unknown => false,
            };
            if !fits {
                let (open, close) = if shape == Shape::Atom { ("", "") } else { ("(", ")") };
                p.insert_at(m, &format!("({}){open}", int_name(false, size)));
                p.write(close);
            }
        }
    }
}
