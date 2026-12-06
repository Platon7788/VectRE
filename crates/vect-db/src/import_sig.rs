//! An import's signature from its decorated name.
//!
//! An import has no body to infer a signature from, but an MSVC C++ name
//! states the declaration: calling convention, `this`, every parameter type
//! and the return type (`??4UObject@@QAEAAV0@ABV0@@Z` is
//! `UObject& __thiscall UObject::operator=(const UObject&)`: `this` in `ecx`,
//! one stack argument, an integer return). The call site then passes exactly
//! these arguments — `this` included, even when the caller's `ecx` arrives
//! untouched from its own entry. A name that leaves a size open (a class by
//! value, a class return, a pointer to member) gives no signature at all.
//! An undecorated C runtime name takes its declaration from a table
//! ([`crt`]).
mod crt;

use rdex::facts::{Builtin, CallingConvention, MemberKind, MsvcSymbol, MsvcType};
use vect_decomp::{Abi, Confidence, Convention, Param, ParamLoc, Return, Signature, ValueKind};

use crate::import_purge::{import_purge, is_float, stack_size};

/// The signature of an import named `name` in a `bits`-bit image; `None`
/// when the name is neither a decorated function nor a listed C runtime
/// function, is variadic, or leaves a size open.
#[must_use]
pub fn import_signature(name: &str, bits: u32) -> Option<Signature> {
    if !name.starts_with('?') {
        return crt::signature(name, bits);
    }
    let answer = rdex::facts::msvc_structured(name).ok()?;
    let Ok(MsvcSymbol::Function(f)) = answer.structure else { return None };
    let abi = Abi::for_bits(bits);
    let sig = &f.signature;
    // `...`: the arguments are the call's, not the declaration's — the
    // declared ones alone would read as the whole list (`f(...)` as
    // `f(void)`, taking no `xmm0`), as the C runtime's variadic functions
    // are not listed either.
    if sig.variadic {
        return None;
    }
    let this = f
        .class
        .member
        .as_ref()
        .is_some_and(|m| matches!(m.kind, MemberKind::Instance | MemberKind::Virtual));
    let ret = match &sig.return_type {
        None | Some(MsvcType::Builtin { kind: Builtin::Void, .. }) => None,
        Some(t) => Some(return_of(t, &abi)?),
    };
    let declared: Vec<&MsvcType> = match sig.parameters.as_slice() {
        [MsvcType::Builtin { kind: Builtin::Void, .. }] => Vec::new(),
        ps => ps.iter().collect(),
    };
    // Positions: `this` first, then the declared parameters.
    let mut kinds: Vec<(ValueKind, u32)> = Vec::new();
    if this {
        kinds.push((ValueKind::Int, u32::from(abi.ptr)));
    }
    for t in &declared {
        let size = if bits == 64 { slot64(t)? } else { stack_size(t)? };
        kinds.push((if is_float(t) { ValueKind::Float } else { ValueKind::Int }, size));
    }
    let (convention, purge) = if bits == 64 {
        (Convention::Win64, 0)
    } else {
        let convention = match sig.calling_convention {
            CallingConvention::Cdecl => Convention::Cdecl,
            CallingConvention::Stdcall => Convention::Stdcall,
            CallingConvention::Thiscall => Convention::Thiscall,
            CallingConvention::Fastcall => Convention::Fastcall,
            _ => return None,
        };
        (convention, import_purge(name)?)
    };
    let mut params = Vec::with_capacity(kinds.len());
    let mut stack = if bits == 64 { 40 } else { i64::from(abi.ptr) };
    let mut fast_regs = 0usize;
    for (index, &(kind, size)) in kinds.iter().enumerate() {
        let loc = if bits == 64 {
            if index < 4 {
                let file = if kind == ValueKind::Float { abi.float_args } else { abi.int_args };
                ParamLoc::Reg(file[index])
            } else {
                ParamLoc::Stack { offset: stack }
            }
        } else {
            match convention {
                Convention::Thiscall if index == 0 => ParamLoc::Reg(abi.fastcall_args[0]),
                Convention::Fastcall if fast_regs < 2 && size == 4 && kind == ValueKind::Int => {
                    fast_regs += 1;
                    ParamLoc::Reg(abi.fastcall_args[fast_regs - 1])
                }
                _ => ParamLoc::Stack { offset: stack },
            }
        };
        let size = match loc {
            ParamLoc::Reg(_) => abi.ptr,
            ParamLoc::Stack { .. } => {
                let step = if bits == 64 { 8 } else { i64::from(size) };
                stack += step;
                u16::try_from(step).ok()?
            }
        };
        params.push(Param { index, loc, kind, size, confidence: Confidence::Confirmed });
    }
    // Win64 positions beyond four sit after the home area; fastcall and
    // thiscall positions are numbered with their registers first, which is
    // the order above. A fastcall register argument after a stack one would
    // reorder positions: no such signature is given.
    if convention == Convention::Fastcall
        && params
            .iter()
            .skip_while(|p| matches!(p.loc, ParamLoc::Reg(_)))
            .any(|p| matches!(p.loc, ParamLoc::Reg(_)))
    {
        return None;
    }
    Some(Signature {
        convention,
        convention_confidence: Confidence::Confirmed,
        params,
        ret,
        purge,
        preserved: Vec::new(),
        noreturn: false,
        out_params: Vec::new(),
        reservation_access: Vec::new(),
        fixed_x86_status: None,
        ignores_entry_x86_eax: false,
        ret_byte_fit: false,
        ret_pending: false,
        ret_width_guessed: false,
        ret_proof: Vec::new(),
        confidence: Confidence::Confirmed,
    })
}

/// x86: the stack words a variadic function named `name` takes before its
/// `...` — `this` included, as an x86 variadic member takes it on the stack
/// (`__cdecl`). `None` off x86, for a name that is no variadic decorated
/// function, or that leaves a size open.
#[must_use]
pub fn variadic_fixed_words(name: &str, bits: u32) -> Option<usize> {
    if bits != 32 || !name.starts_with('?') {
        return None;
    }
    let answer = rdex::facts::msvc_structured(name).ok()?;
    let Ok(MsvcSymbol::Function(f)) = answer.structure else { return None };
    if !f.signature.variadic {
        return None;
    }
    let this = f
        .class
        .member
        .as_ref()
        .is_some_and(|m| matches!(m.kind, MemberKind::Instance | MemberKind::Virtual));
    let mut words = usize::from(this);
    for t in &f.signature.parameters {
        if matches!(t, MsvcType::Builtin { kind: Builtin::Void, .. }) {
            continue;
        }
        words += stack_size(t)?.div_ceil(4) as usize;
    }
    Some(words)
}

/// The return of type `t`: an integer or pointer in `eax`/`rax` (`edx:eax`
/// for a 64-bit integer on x86), a float in `xmm0` on x64, a `double` in
/// `st(0)` on x86. An x86 `float` (`st(0)` holding a widened value) and a
/// class return (a hidden pointer whose placement depends on the class)
/// give `None`.
fn return_of(t: &MsvcType, abi: &Abi) -> Option<Return> {
    let (kind, size) = match t {
        MsvcType::Builtin { kind, .. } => match kind {
            Builtin::Bool | Builtin::Char | Builtin::SignedChar | Builtin::UnsignedChar => {
                (ValueKind::Int, 1)
            }
            Builtin::Short | Builtin::UnsignedShort | Builtin::WcharT | Builtin::Char16 => {
                (ValueKind::Int, 2)
            }
            Builtin::Int64 | Builtin::UnsignedInt64 => (ValueKind::Int, 8),
            Builtin::Float if abi.bits == 64 => (ValueKind::Float, 4),
            Builtin::Double | Builtin::LongDouble => (ValueKind::Float, 8),
            Builtin::Float => return None,
            Builtin::Void | Builtin::Auto | Builtin::DecltypeAuto => return None,
            _ => (ValueKind::Int, 4),
        },
        MsvcType::Enum { .. } => (ValueKind::Int, 4),
        MsvcType::Pointer(p) if p.member_of.is_none() => (ValueKind::Int, abi.ptr),
        _ => return None,
    };
    Some(Return { kind, size, confidence: Confidence::Confirmed })
}

/// Bytes of an x64 argument: anything that fits a register takes one
/// 8-byte slot; a class by value or a pointer to member: not settled.
fn slot64(t: &MsvcType) -> Option<u32> {
    stack_size(t).map(|_| 8)
}

#[cfg(test)]
mod tests {
    use super::import_signature;
    use vect_decomp::abi::{RCX, RDX};
    use vect_decomp::{Convention, ParamLoc, ValueKind};

    #[test]
    fn a_variadic_name_counts_its_fixed_words() {
        use super::variadic_fixed_words;
        assert_eq!(variadic_fixed_words("?debugf@@YAXPB_WZZ", 32), Some(1));
        assert_eq!(variadic_fixed_words("?Logf@FOutputDevice@@QAAXW4EName@@PB_WZZ", 32), Some(3));
        assert_eq!(variadic_fixed_words("?f@@YAXNZZ", 32), Some(2), "a double");
        assert_eq!(variadic_fixed_words("?f@@YAXZZ", 32), Some(0));
        assert_eq!(variadic_fixed_words("?f@A@@QAEXH@Z", 32), None, "not variadic");
        assert_eq!(variadic_fixed_words("?debugf@@YAXPB_WZZ", 64), None);
    }

    /// `int f(int, ...)` declares only its fixed arguments: no signature,
    /// not one that reads as `int f(int)`.
    #[test]
    fn a_variadic_declaration_gives_no_signature() {
        assert!(import_signature("?f@@YAHH@Z", 64).is_some());
        assert!(import_signature("?f@@YAHHZZ", 64).is_none());
        assert!(import_signature("?f@@YAHZZ", 64).is_none());
    }

    #[test]
    fn a_thiscall_operator_takes_this_in_ecx_and_its_reference_on_the_stack() {
        let s = import_signature("??4UObject@@QAEAAV0@ABV0@@Z", 32).unwrap();
        assert_eq!(s.convention, Convention::Thiscall);
        assert_eq!(s.purge, 4);
        assert_eq!(s.params.len(), 2);
        assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
        assert_eq!(s.params[1].loc, ParamLoc::Stack { offset: 4 });
        assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Int, 4)));
    }

    #[test]
    fn stdcall_fastcall_and_x64_positions() {
        // `void __stdcall g(int, double)`: stack 4 and 8.
        let s = import_signature("?g@@YGXHN@Z", 32).unwrap();
        assert_eq!(s.params[1].loc, ParamLoc::Stack { offset: 8 });
        assert_eq!((s.params[1].kind, s.params[1].size), (ValueKind::Float, 8));
        assert!(s.ret.is_none());
        // `void __fastcall h(int, int, int)`: ecx, edx, then the stack.
        let s = import_signature("?h@@YIXHHH@Z", 32).unwrap();
        assert_eq!(s.params[1].loc, ParamLoc::Reg(RDX));
        assert_eq!(s.params[2].loc, ParamLoc::Stack { offset: 4 });
        // x64 member `void S::m(int)`: `this` in rcx, the int in rdx.
        let s = import_signature("?m@S@@QEAAXH@Z", 64).unwrap();
        assert_eq!(s.convention, Convention::Win64);
        assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
        assert_eq!(s.params[1].loc, ParamLoc::Reg(RDX));
        // A class by value: no signature.
        assert!(import_signature("?m@S@@QAEXUT@@@Z", 32).is_none());
    }
}
