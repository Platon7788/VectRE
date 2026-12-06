//! A single verified PE32 IAT jump, not a C call that copies FP values.
use super::*;
use crate::signature::{Confidence, ParamLoc};

/// Observation of the exact native entry jump and its ordinary CRT import.
/// The caller binds the current PE bytes, the IAT entry and the declared ABI.
#[derive(Clone, Copy)]
pub struct Pe32DoubleThunk<'a> {
    pub slot: u64,
    pub target: &'a str,
    pub arity: usize,
    /// False if the actual entry ABI is missing or contradicts the import.
    pub signature_agrees: bool,
}

pub(super) use crate::c_check::PE32_ADDRESS_BITS as ADDRESS_BITS;

pub(super) fn declare_address_bits(p: &mut Printer) {
    p.write("#ifndef __VECT_PE32_ARG_BITS\n#define __VECT_PE32_ARG_BITS\n");
    p.write(&format!(
        "static uint64_t __cdecl {ADDRESS_BITS}(const double *p) {{ uint64_t x; memcpy(&x, p, 8); return x; }}\n#endif\n"
    ));
}

/// A separate cdecl function that takes words, not C double values. Its
/// entry stack is the declared double callee's stack, byte for byte.
pub(super) fn raw_bridge(
    p: &mut Printer,
    name: &str,
    symbol: Symbol,
    arity: usize,
    wrapper: &str,
    cell: &str,
) {
    let proto = if arity == 1 { "double" } else { "double, double" };
    let args = if arity == 1 { "uint64_t a0" } else { "uint64_t a0, uint64_t a1" };
    p.write("#if defined(_MSC_VER) && defined(_M_IX86)\ndouble __cdecl ");
    p.write_symbol(name, symbol);
    p.write(&format!("({proto});\nstatic double (__cdecl *const {cell})({proto}) = "));
    p.write_symbol(name, symbol);
    p.write(";\n#pragma warning(push)\n#pragma warning(disable: 4100)\n");
    p.write(&format!("static __declspec(naked) double __cdecl {wrapper}({args}) {{\n"));
    p.write(&format!("    __asm {{ jmp dword ptr [{cell}] }}\n"));
    p.write(
        "}\n#pragma warning(pop)\n#else\n#error PE32 raw double call requires MS x86 asm\n#endif\n",
    );
}

pub(super) fn emit(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    addr: u64,
    names: Option<&dyn crate::NameLookup>,
    imports: Option<&BTreeMap<u64, String>>,
    proof: Pe32DoubleThunk<'_>,
) -> Option<Decompiled> {
    let Pe32DoubleThunk { slot, target, arity, signature_agrees } = proof;
    if !signature_agrees
        || !matches!(arity, 1 | 2)
        || imports?.get(&slot)? != target
        || !target.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || !target.starts_with(|c: char| c.is_ascii_lowercase())
        || sig.convention != crate::Convention::Cdecl
        || sig.convention_confidence != Confidence::Confirmed
        || sig.purge != 0
        || sig.noreturn
        || sig.params.len() != arity
        || !sig.ret.is_some_and(|r| {
            r.kind == ValueKind::Float && r.size == 8 && r.confidence == Confidence::Confirmed
        })
        || !sig.params.iter().enumerate().all(|(i, q)| {
            q.index == i
                && q.loc == (ParamLoc::Stack { offset: 4 + 8 * i as i64 })
                && q.kind == ValueKind::Float
                && q.size == 8
                && q.confidence == Confidence::Confirmed
        })
    {
        return None;
    }
    let [block] = high.blocks.as_slice() else { return None };
    if high.entry != Some(block.id)
        || block.start != addr
        || !block.succs.is_empty()
        || st.root.is_none()
    {
        return None;
    }
    let mut p = Printer::new(Abi::for_bits(32), None, names);
    p.func_addr = addr;
    let name = p.func_name(addr);
    let cell = format!("__vect_pe32_target_{addr:X}");
    if name == target || name == cell {
        return None;
    }
    let proto = if arity == 1 { "double" } else { "double, double" };
    let params = if arity == 1 { "double a0" } else { "double a0, double a1" };
    p.write("#include <stdint.h>\n#if defined(_MSC_VER) && defined(_M_IX86)\n");
    p.write("double __cdecl ");
    p.write_symbol(target, Symbol::Import(slot));
    p.write(&format!("({proto});\nstatic double (__cdecl *const {cell})({proto}) = "));
    p.write_symbol(target, Symbol::Import(slot));
    p.write(";\n#pragma warning(push)\n#pragma warning(disable: 4100)\n");
    p.write("__declspec(naked) double __cdecl ");
    p.write_symbol(&name, Symbol::Function(addr));
    p.write(&format!("({params}) {{\n"));
    let line = p.line;
    p.write(&format!("    __asm {{ jmp dword ptr [{cell}] }}"));
    p.push_span(line, 5, vec![addr], None);
    p.write(
        "\n}\n#pragma warning(pop)\n#else\n#error PE32 double thunk requires MS x86 asm\n#endif\n",
    );
    Some(p.finish())
}
