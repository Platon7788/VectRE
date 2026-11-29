//! Signatures of undecorated C runtime imports, by name.
//!
//! A C name states nothing about its declaration, but the C runtime's are
//! fixed by the standard and the UCRT headers: `double floor(double)`,
//! `__time64_t _time64(__time64_t *)`. An x86 caller of `floor` reads the
//! result from `st(0)`, of `_time64` from `edx:eax`; without the declaration
//! the decompiler saw neither and read an undefined register after the call.
//!
//! MSVC's SSE2 math entry points (`__libm_sse2_sin_precise`, called by
//! `/arch:SSE2` code for `sin`) are not cdecl: the argument and the result
//! travel in `xmm0` (`pow`, `atan2`: `xmm0`, `xmm1`) — x86 `__vectorcall`.
//!
//! Only names whose declaration is settled are listed; anything else is
//! `None`, as before. Variadic functions (`printf`) are not listed: their
//! argument count is the call's, not the callee's.
use vect_decomp::{
    Abi, Confidence, Convention, OutParam, Param, ParamLoc, Return, Signature, ValueKind,
};

/// `return=params`, one letter per type: `v` void, `i` `int` (four bytes),
/// `z` `size_t` (a pointer's width), `p` a pointer, `l` a 64-bit integer,
/// `d` `double`.
const CRT: &[(&str, &str)] = &[
    // <math.h>
    ("acos", "d=d"),
    ("asin", "d=d"),
    ("atan", "d=d"),
    ("atan2", "d=dd"),
    ("ceil", "d=d"),
    ("cos", "d=d"),
    ("cosh", "d=d"),
    ("exp", "d=d"),
    ("fabs", "d=d"),
    ("floor", "d=d"),
    ("fmod", "d=dd"),
    ("frexp", "d=dp"),
    ("ldexp", "d=di"),
    ("log", "d=d"),
    ("log10", "d=d"),
    ("modf", "d=dp"),
    ("pow", "d=dd"),
    ("sin", "d=d"),
    ("sinh", "d=d"),
    ("sqrt", "d=d"),
    ("tan", "d=d"),
    ("tanh", "d=d"),
    // <time.h>
    ("_difftime64", "d=ll"),
    ("_gmtime64", "p=p"),
    ("_localtime64", "p=p"),
    ("_mktime64", "l=p"),
    ("_time64", "l=p"),
    ("clock", "i="),
    ("strftime", "z=pzpp"),
    // <string.h>, <ctype.h>
    ("memchr", "p=piz"),
    ("memcmp", "i=ppz"),
    ("memcpy", "p=ppz"),
    ("memmove", "p=ppz"),
    ("memset", "p=piz"),
    ("strchr", "p=pi"),
    ("strcmp", "i=pp"),
    ("strcoll", "i=pp"),
    ("strcpy", "p=pp"),
    ("strerror", "p=i"),
    ("strlen", "z=p"),
    ("strncmp", "i=ppz"),
    ("strpbrk", "p=pp"),
    ("strrchr", "p=pi"),
    ("strspn", "z=pp"),
    ("strstr", "p=pp"),
    ("isalnum", "i=i"),
    ("isalpha", "i=i"),
    ("iscntrl", "i=i"),
    ("isdigit", "i=i"),
    ("isgraph", "i=i"),
    ("islower", "i=i"),
    ("ispunct", "i=i"),
    ("isspace", "i=i"),
    ("isupper", "i=i"),
    ("isxdigit", "i=i"),
    ("tolower", "i=i"),
    ("toupper", "i=i"),
    // <errno.h>: `errno` is `(*_errno())`.
    ("_errno", "p="),
    // <stdlib.h>
    ("free", "v=p"),
    ("getenv", "p=p"),
    ("malloc", "p=z"),
    ("realloc", "p=pz"),
    ("strtod", "d=pp"),
    ("system", "i=p"),
    // <stdio.h>
    ("clearerr", "v=p"),
    ("fclose", "i=p"),
    ("feof", "i=p"),
    ("ferror", "i=p"),
    ("fflush", "i=p"),
    ("fgets", "p=pip"),
    ("fopen", "p=pp"),
    ("fputs", "i=pp"),
    ("fread", "z=pzzp"),
    ("freopen", "p=ppp"),
    ("fwrite", "z=pzzp"),
    ("getc", "i=p"),
    ("remove", "i=p"),
    ("rename", "i=pp"),
    ("setvbuf", "i=ppiz"),
    ("tmpfile", "p="),
    ("ungetc", "i=ip"),
    ("_fileno", "i=p"),
    ("_fseeki64", "i=pli"),
    ("_ftelli64", "l=p"),
    ("_pclose", "i=p"),
    ("_popen", "p=pp"),
    // <locale.h>
    ("localeconv", "p="),
    ("setlocale", "p=ip"),
];

/// Bytes a callee writes through a pointer argument before returning:
/// `(name, argument, bytes)` ([`OutParam`]).
const WRITES: &[(&str, usize, u16)] = &[("frexp", 1, 4), ("modf", 1, 8), ("_time64", 0, 8)];

/// SSE2 math entry points of MSVC's CRT taking one `double` / two.
const SSE2_UNARY: &[&str] =
    &["acos", "asin", "atan", "cos", "exp", "log", "log10", "sin", "sqrt", "tan"];
const SSE2_BINARY: &[&str] = &["atan2", "pow"];

/// The declaration of an undecorated C runtime import in a `bits`-bit
/// image; `None` for a name not listed.
pub(super) fn signature(name: &str, bits: u32) -> Option<Signature> {
    let abi = Abi::for_bits(bits);
    if let Some(n) = bits.eq(&32).then(|| sse2_arity(name)).flatten() {
        let params = (0..n)
            .map(|index| Param {
                index,
                loc: ParamLoc::Reg(vect_decomp::abi::xmm(index as u8)),
                kind: ValueKind::Float,
                size: 8,
                confidence: Confidence::Confirmed,
            })
            .collect();
        return Some(declared(Convention::Vectorcall, params, Some((ValueKind::Float, 8)), &[]));
    }
    let &(_, spec) = CRT.iter().find(|(n, _)| *n == name)?;
    let (ret, args) = spec.split_once('=')?;
    let ret = match ret {
        "v" => None,
        t => Some(kind_size(t.chars().next()?, &abi)?),
    };
    let mut params = Vec::new();
    let mut stack = if bits == 64 { 40 } else { 4 };
    for (index, t) in args.chars().enumerate() {
        let (kind, size) = kind_size(t, &abi)?;
        let loc = if bits == 64 && index < 4 {
            let file = if kind == ValueKind::Float { abi.float_args } else { abi.int_args };
            ParamLoc::Reg(file[index])
        } else {
            ParamLoc::Stack { offset: stack }
        };
        let size = match loc {
            ParamLoc::Reg(_) => abi.ptr,
            ParamLoc::Stack { .. } => {
                let step = if bits == 64 { 8 } else { size.max(4) };
                stack += i64::from(step);
                step
            }
        };
        params.push(Param { index, loc, kind, size, confidence: Confidence::Confirmed });
    }
    let writes: Vec<OutParam> = WRITES
        .iter()
        .filter(|(n, ..)| *n == name)
        .map(|&(_, index, size)| OutParam { index, size })
        .collect();
    let convention = if bits == 64 { Convention::Win64 } else { Convention::Cdecl };
    Some(declared(convention, params, ret, &writes))
}

/// `__libm_sse2_<f>[_precise]` (imported as `_libm_sse2_<f>…`): its
/// argument count.
fn sse2_arity(name: &str) -> Option<usize> {
    let f = name.trim_start_matches('_').strip_prefix("libm_sse2_")?;
    let f = f.strip_suffix("_precise").unwrap_or(f);
    if SSE2_UNARY.contains(&f) {
        Some(1)
    } else if SSE2_BINARY.contains(&f) {
        Some(2)
    } else {
        None
    }
}

fn kind_size(t: char, abi: &Abi) -> Option<(ValueKind, u16)> {
    Some(match t {
        'i' => (ValueKind::Int, 4),
        'z' | 'p' => (ValueKind::Int, abi.ptr),
        'l' => (ValueKind::Int, 8),
        'd' => (ValueKind::Float, 8),
        _ => return None,
    })
}

fn declared(
    convention: Convention,
    params: Vec<Param>,
    ret: Option<(ValueKind, u16)>,
    writes: &[OutParam],
) -> Signature {
    Signature {
        convention,
        convention_confidence: Confidence::Confirmed,
        params,
        ret: ret.map(|(kind, size)| Return { kind, size, confidence: Confidence::Confirmed }),
        // cdecl and Win64: the caller pops; the SSE2 entry points take
        // nothing on the stack.
        purge: 0,
        preserved: Vec::new(),
        noreturn: false,
        out_params: writes.to_vec(),
        ret_byte_fit: false,
        ret_pending: false,
        ret_width_guessed: false,
        ret_proof: Vec::new(),
        confidence: Confidence::Confirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::signature;
    use vect_decomp::abi::{RCX, xmm};
    use vect_decomp::{Convention, OutParam, ParamLoc, ValueKind};

    #[test]
    fn floor_takes_a_double_on_the_stack_and_returns_a_double() {
        let s = signature("floor", 32).unwrap();
        assert_eq!(s.convention, Convention::Cdecl);
        assert_eq!(s.params.len(), 1);
        assert_eq!(s.params[0].loc, ParamLoc::Stack { offset: 4 });
        assert_eq!((s.params[0].kind, s.params[0].size), (ValueKind::Float, 8));
        assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Float, 8)));
        // `ldexp(double, int)`: the int after the double's eight bytes.
        let s = signature("ldexp", 32).unwrap();
        assert_eq!(s.params[1].loc, ParamLoc::Stack { offset: 12 });
        // Win64: the double in xmm0.
        let s = signature("floor", 64).unwrap();
        assert_eq!(s.params[0].loc, ParamLoc::Reg(xmm(0)));
    }

    #[test]
    fn time_returns_sixty_four_bits_and_writes_through_its_pointer() {
        let s = signature("_time64", 32).unwrap();
        assert_eq!(s.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Int, 8)));
        assert_eq!(s.out_params, vec![OutParam { index: 0, size: 8 }]);
        let s = signature("memcpy", 64).unwrap();
        assert_eq!(s.params[0].loc, ParamLoc::Reg(RCX));
        assert_eq!(s.params[2].size, 8);
    }

    #[test]
    fn sse2_math_takes_and_returns_in_xmm0() {
        let s = signature("_libm_sse2_sin_precise", 32).unwrap();
        assert_eq!(s.convention, Convention::Vectorcall);
        assert_eq!(s.params.len(), 1);
        assert_eq!(s.params[0].loc, ParamLoc::Reg(xmm(0)));
        let s = signature("__libm_sse2_pow_precise", 32).unwrap();
        assert_eq!(s.params[1].loc, ParamLoc::Reg(xmm(1)));
        assert!(signature("_libm_sse2_sin_precise", 64).is_none());
        assert!(signature("printf", 32).is_none());
    }
}
