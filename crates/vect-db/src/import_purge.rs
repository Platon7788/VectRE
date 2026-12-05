//! x86 stack purge of an import from its name.
//!
//! An import's body is not in the image, so its `ret N` cannot be read; but
//! a decorated name states the contract. MSVC C++ names carry the calling
//! convention and every parameter type (`??4UObject@@QAEAAV0@ABV0@@Z`:
//! `__thiscall`, one reference — the callee pops 4 bytes); C `__stdcall`
//! names carry the byte count (`_Sleep@4`). This is an exact source: the
//! purge follows from the declaration the compiler itself used. Whatever the
//! name does not settle — a class passed or returned by value (its size is
//! not in the name), a pointer to member, a `__fastcall` byte count — is
//! `None`, never a guess.
use rdex::facts::{
    Builtin, CallingConvention, MemberKind, MsvcFunction, MsvcSymbol, MsvcType, PointerType,
};

/// Bytes the callee pops on x86 for an import named `name`; `None` when the
/// name does not settle it. An undecorated one is settled by its declaration
/// ([`crate::import_signature`]).
#[must_use]
pub fn import_purge(name: &str) -> Option<u32> {
    if name.starts_with('?') {
        let answer = rdex::facts::msvc_structured(name).ok()?;
        return match answer.structure {
            Ok(MsvcSymbol::Function(f)) => function_purge(&f),
            _ => None,
        };
    }
    stdcall_suffix(name).or_else(|| Some(crate::import_signature(name, 32)?.purge))
}

/// `_Name@N` / `Name@N` (`__stdcall`): the callee pops `N`. `@Name@N` is
/// `__fastcall` — `N` counts the register arguments too, so it is no purge.
fn stdcall_suffix(name: &str) -> Option<u32> {
    if name.starts_with('@') {
        return None;
    }
    let (stem, bytes) = name.rsplit_once('@')?;
    let stem = stem.strip_prefix('_').unwrap_or(stem);
    let ident = !stem.is_empty()
        && stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !stem.starts_with(|c: char| c.is_ascii_digit());
    if !ident || bytes.is_empty() || !bytes.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = bytes.parse().ok()?;
    (n.is_multiple_of(4) && n <= 1024).then_some(n)
}

fn function_purge(f: &MsvcFunction) -> Option<u32> {
    let sig = &f.signature;
    let instance = f
        .class
        .member
        .as_ref()
        .is_some_and(|m| matches!(m.kind, MemberKind::Instance | MemberKind::Virtual));
    match sig.calling_convention {
        // The caller pops (and a variadic callee cannot know the count).
        CallingConvention::Cdecl => return Some(0),
        _ if sig.variadic => return Some(0),
        CallingConvention::Stdcall | CallingConvention::Thiscall | CallingConvention::Fastcall => {}
        _ => return None,
    }
    let params: Vec<u32> = match sig.parameters.as_slice() {
        // `(void)`.
        [MsvcType::Builtin { kind: Builtin::Void, .. }] => Vec::new(),
        ps => ps.iter().map(stack_size).collect::<Option<_>>()?,
    };
    let mut on_stack: u32 = if sig.calling_convention == CallingConvention::Fastcall {
        // The first two arguments that fit a register (integral or pointer,
        // at most 4 bytes) go to `ecx`, `edx`; the rest stay on the stack.
        let mut regs = 0;
        let mut sum = 0;
        for (p, &size) in sig.parameters.iter().zip(&params) {
            if regs < 2 && size == 4 && !is_float(p) {
                regs += 1;
            } else {
                sum += size;
            }
        }
        sum
    } else {
        params.iter().sum()
    };
    // A class returned by value: a member function returns it through a
    // hidden pointer, pushed by the caller and popped with the arguments; a
    // free function may return a small one in `edx:eax` — its size is not in
    // the name.
    if let Some(MsvcType::Class { .. }) = &sig.return_type {
        if !instance || sig.calling_convention != CallingConvention::Thiscall {
            return None;
        }
        on_stack += 4;
    }
    Some(on_stack)
}

/// Stack bytes of one x86 argument; `None` when the name does not say.
pub(crate) fn stack_size(t: &MsvcType) -> Option<u32> {
    match t {
        MsvcType::Builtin { kind, .. } => match kind {
            Builtin::Int64 | Builtin::UnsignedInt64 | Builtin::Double | Builtin::LongDouble => {
                Some(8)
            }
            Builtin::Void | Builtin::Auto | Builtin::DecltypeAuto => None,
            _ => Some(4),
        },
        MsvcType::Enum { .. } => Some(4),
        MsvcType::Pointer(p) => pointer_size(p),
        // An array or a function parameter decays to a pointer.
        MsvcType::Array(_) | MsvcType::Function(_) => Some(4),
        _ => None,
    }
}

/// A pointer or reference is a word; a pointer to member varies with the
/// class's inheritance, which the name does not carry.
fn pointer_size(p: &PointerType) -> Option<u32> {
    p.member_of.is_none().then_some(4)
}

pub(crate) fn is_float(t: &MsvcType) -> bool {
    matches!(
        t,
        MsvcType::Builtin { kind: Builtin::Float | Builtin::Double | Builtin::LongDouble, .. }
    )
}

#[cfg(test)]
mod tests {
    use super::import_purge;

    #[test]
    fn decorated_names_state_the_purge() {
        // `UObject& UObject::operator=(const UObject&)` — thiscall, one ref.
        assert_eq!(import_purge("??4UObject@@QAEAAV0@ABV0@@Z"), Some(4));
        // `void __thiscall FString::Empty(void)`.
        assert_eq!(import_purge("?Empty@FString@@QAEXXZ"), Some(0));
        // `int __cdecl printf(const char*, ...)`.
        assert_eq!(import_purge("?f@@YAHPBDZZ"), Some(0));
        // `void __stdcall g(int, double)`.
        assert_eq!(import_purge("?g@@YGXHN@Z"), Some(12));
        // `void __fastcall h(int, int, int)` — two in registers.
        assert_eq!(import_purge("?h@@YIXHHH@Z"), Some(4));
        // `void __thiscall S::m(struct T)` — a class by value: unknown size.
        assert_eq!(import_purge("?m@S@@QAEXUT@@@Z"), None);
        // C stdcall and fastcall decorations.
        assert_eq!(import_purge("_Sleep@4"), Some(4));
        assert_eq!(import_purge("CreateFileA@28"), Some(28));
        assert_eq!(import_purge("@Fast@8"), None);
        // Undecorated: nothing is said.
        assert_eq!(import_purge("Sleep"), None);
    }
}
