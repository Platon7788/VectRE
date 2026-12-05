//! The calling convention in the printed C, in the form MSVC uses (x86; Win64
//! has one).
//!
//! C has no `__thiscall`. `__fastcall` passes the object in `ecx` too, and
//! its second argument, in `edx`, is one nobody reads. Arguments in registers
//! no convention names — `eax` of the 64-bit shift helpers, `ecx` beside
//! stack arguments the caller frees — go through a small function that puts
//! them there: [`declare_call`].
use super::*;
use crate::high::Passing;
use crate::signature::{Param, ParamLoc};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Convention {
    /// `cdecl`, Win64.
    #[default]
    C,
    Stdcall,
    Fastcall,
    Thiscall,
    Vectorcall,
    /// None: registers C cannot name.
    Machine(Passing),
}

impl Convention {
    /// `bytes` is what the arguments take on the stack.
    pub fn of(passing: Passing, bytes: u32) -> Convention {
        let Passing { ecx_edx, eax, vector, purge, .. } = passing;
        match (ecx_edx, purge) {
            _ if vector => Convention::Vectorcall,
            _ if eax => Convention::Machine(passing),
            (0, 0) => Convention::C,
            (0, _) => Convention::Stdcall,
            (_, 0) if bytes > 0 => Convention::Machine(passing),
            (1, 1..) => Convention::Thiscall,
            _ => Convention::Fastcall,
        }
    }

    /// Before the function's name.
    pub fn keyword(self) -> &'static str {
        match self {
            Convention::C | Convention::Machine(_) => "",
            Convention::Stdcall => "__stdcall ",
            Convention::Fastcall | Convention::Thiscall => "__fastcall ",
            Convention::Vectorcall => "__vectorcall ",
        }
    }
}

/// The name a call of `name` uses when [`declare_call`] makes it.
pub(super) const CALL: &str = "__vect_call_";

/// `static T __vect_call_f(args)`: calls `f`, declared above, with its
/// arguments where `passing` has them. `sizes` are theirs in order, `before`
/// the result's type, `params` the parameters `a0`, `a1`, ….
pub(super) fn declare_call(
    p: &mut Printer,
    name: &str,
    passing: Passing,
    sizes: &[u32],
    before: &str,
    params: &str,
) {
    let first = usize::from(passing.ecx_edx);
    let last = sizes.len() - usize::from(passing.eax);
    let mut code = String::new();
    let mut bytes = 0;
    for i in (first..last).rev() {
        for at in (0..sizes[i].div_ceil(4)).rev() {
            code += &format!(" __asm push dword ptr a{i}[{}]", 4 * at);
            bytes += 4;
        }
    }
    for (i, reg) in ["ecx", "edx"].into_iter().enumerate().take(first) {
        code += &format!(" __asm mov {reg}, a{i}");
    }
    if passing.eax {
        code += &format!(" __asm mov eax, a{last}");
    }
    code += &format!(" __asm call {name}");
    if bytes > 0 && passing.purge == 0 {
        code += &format!(" __asm add esp, {bytes}");
    }
    p.write(&format!("static {before}{CALL}{name}({params}) {{{code} }}\n"));
}

/// Whether parameter `q` of the function itself is in a register C cannot
/// name: the body takes it as any register read on entry ([`environment`]).
pub(super) fn is_entry(own: Convention, q: &Param) -> bool {
    matches!(own, Convention::Machine(_)) && matches!(q.loc, ParamLoc::Reg(_))
}

/// Such parameters and the functions that give their registers.
fn entries<'s>(p: &Printer, sig: &'s Signature) -> Vec<(&'s Param, String)> {
    let regs = sig.params.iter().filter(|q| is_entry(p.own_convention, q));
    let named = regs.filter_map(|q| match q.loc {
        ParamLoc::Reg(r) => Some((q, environment::provider(&p.abi, r.offset))),
        ParamLoc::Stack { .. } => None,
    });
    named.collect()
}

pub(super) fn declare_entries(p: &mut Printer, sig: &Signature, passing: Passing) {
    if passing.eax {
        semantic::refuse(p, "C emission: an argument comes in a register C cannot name");
    }
    for (_, name) in entries(p, sig) {
        p.write(&format!("{} {name}(void);\n", tname(&p.abi, false, p.abi.ptr)));
    }
}

/// At entry they are locals.
pub(super) fn entry_params(p: &mut Printer, high: &HighFunc, sig: &Signature) {
    for (param, name) in entries(p, sig) {
        let ty = param_type(p, high, param);
        let cast =
            if p.param_ty.contains_key(&param.index) { format!("({ty})") } else { String::new() };
        p.write(&format!("    {ty} a{} = {cast}{name}();\n", param.index));
    }
}
