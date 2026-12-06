//! Public C rendering boundaries for the scalar SSE square-root support.
mod common;

use std::collections::BTreeMap;

use common::{ORIGIN, budget, build, origin};
use iced_x86::code_asm::*;
use vect_decomp::structure::Structured;
use vect_decomp::{
    Abi, AliasClass, CallTarget, Decompiled, DiagnosticKind, ExprKind, HighBlock, HighFunc,
    MAX_C_BYTES, Signature, Stmt, Symbol, analyze_frame, build_high, build_structure,
    emit_c_capped, infer_signature, precision, undefined_reads,
};
use vect_ir::{BlockId, SsaFunc};

const PUSH: &str =
    "#if defined(__clang__)\n#pragma float_control(push)\n#pragma STDC FENV_ACCESS ON\n#endif\n";
const POP: &str = "#if defined(__clang__)\n#pragma float_control(pop)\n#endif\n";
const FP_HEADER: &str = "#include <emmintrin.h>";
const FUNCTION_NAME: &str = "sqrt_leaf";
const CRT_SLOT: u64 = ORIGIN + 0x3000;

struct Render {
    high: HighFunc,
    structured: Structured,
    sig: Signature,
    bits: u32,
}

impl Render {
    fn new(high: HighFunc, sig: Signature, bits: u32) -> Self {
        let st = build_structure(&high, None, None, budget());
        assert!(st.done, "fixture structure: {:?}", st.diagnostics);
        Self { high, structured: st.value, sig, bits }
    }

    fn from_machine(ssa: &SsaFunc, bits: u32) -> Self {
        let abi = Abi::for_bits(bits);
        let frame = analyze_frame(ssa, &abi, budget());
        assert!(frame.done, "fixture frame: {:?}", frame.diagnostics);
        let sig = infer_signature(ssa, &frame.value, &abi, &[], &[], budget());
        assert!(sig.done, "fixture signature: {:?}", sig.diagnostics);
        let high = build_high(ssa, &frame.value, &abi, &sig.value, &[], budget());
        assert!(high.done, "fixture High: {:?}", high.diagnostics);
        Self::new(high.value, sig.value, bits)
    }

    fn capped(&self, cap: usize, imports: Option<&BTreeMap<u64, String>>) -> Decompiled {
        let addr = origin(self.bits);
        let names = BTreeMap::from([(addr, FUNCTION_NAME.to_owned())]);
        emit_c_capped(
            &self.high,
            &self.structured,
            &self.sig,
            addr,
            self.bits,
            None,
            Some(&names),
            imports,
            cap,
        )
    }

    fn store_site(&self) -> u64 {
        self.high
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .find_map(|s| match s {
                Stmt::Store { addr_insn, .. } => Some(*addr_insn),
                _ => None,
            })
            .expect("native memory result store survives High")
    }
}

/// Same memory-in-place leaves as the native C round-trip gate. A visible
/// pointer output keeps the square root alive without an x86 FP return ABI.
fn sse_leaf(bits: u32, width: u16) -> Render {
    let ssa = build(bits, |a| {
        let ptr = if bits == 32 {
            a.mov(ecx, dword_ptr(esp + 4))?;
            ptr(ecx)
        } else {
            ptr(rcx)
        };
        if width == 4 {
            a.sqrtss(xmm0, dword_ptr(ptr))?;
            a.movss(dword_ptr(ptr), xmm0)?;
        } else {
            a.sqrtsd(xmm0, qword_ptr(ptr))?;
            a.movsd_2(qword_ptr(ptr), xmm0)?;
        }
        a.ret()
    });
    Render::from_machine(&ssa, bits)
}

fn budget_exhausted(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted)
}

/// Validate byte-coordinate boundaries even on a partial render.
fn slice_at(c: &Decompiled, line: u32, start: u32, end: u32) -> &str {
    assert!(line > 0 && start > 0 && end >= start);
    c.text
        .lines()
        .nth(line as usize - 1)
        .and_then(|l| l.get(start as usize - 1..end as usize - 1))
        .unwrap_or_else(|| panic!("invalid span {line}:{start}..{end}:\n{}", c.text))
}

fn entry_symbol(c: &Decompiled, bits: u32) -> Option<&str> {
    c.symbols.iter().find_map(|span| {
        (span.symbol == Symbol::Function(origin(bits)))
            .then(|| slice_at(c, span.line, span.col_start, span.col_end))
    })
}

/// There is either one whole wrapper or none; not just matching directive
/// counts. This checks both distinct directive guards and their order.
fn assert_scope(c: &Decompiled, expected: bool) {
    let text = &c.text;
    let count = usize::from(expected);
    for marker in [
        FP_HEADER,
        "#pragma float_control(push)",
        "#pragma STDC FENV_ACCESS ON",
        "#pragma float_control(pop)",
    ] {
        assert_eq!(text.matches(marker).count(), count, "{marker}:\n{text}");
    }
    assert_eq!(text.matches(PUSH).count(), count, "{text}");
    assert_eq!(text.matches(POP).count(), count, "{text}");
    assert_eq!(text.matches("#if defined(__clang__)").count(), count * 2, "{text}");
    if expected {
        let (prefix, scoped) = text.split_once(PUSH).expect("exact prefix");
        let (function, suffix) = scoped.split_once(POP).expect("exact suffix");
        assert!(prefix.contains(FP_HEADER), "{text}");
        assert!(function.contains("sqrt_leaf(") && function.ends_with("}\n"), "{text}");
        assert!(suffix.is_empty(), "pop is outside the entire function:\n{text}");
    }
}

fn assert_scope_and_spans(bits: u32, width: u16) {
    let leaf = sse_leaf(bits, width);
    let c = leaf.capped(MAX_C_BYTES, None);
    assert!(!budget_exhausted(&c), "{}", c.text);
    assert_scope(&c, true);
    assert_eq!(undefined_reads(&c.text), Ok(Vec::new()), "{}", c.text);
    assert_eq!(entry_symbol(&c, bits), Some(FUNCTION_NAME), "{}", c.text);
    let intrinsic = if width == 4 { "_mm_sqrt_ss(" } else { "_mm_sqrt_sd(" };
    // 32-bit cdecl leaf first loads ECX from [ESP+4], a four-byte MOV.
    let sqrt_site = origin(bits) + if bits == 32 { 4 } else { 0 };
    let store_site = leaf.store_site();
    assert!(
        c.spans.iter().any(|span| {
            let code = slice_at(&c, span.line, span.col_start, span.col_end);
            (span.addrs.contains(&sqrt_site) || span.addrs.contains(&store_site))
                && span.expr.is_some()
                && code.contains(intrinsic)
        }),
        "native sqrt or result-store origin must cover the actual C operation: {:?}\n{}",
        c.spans,
        c.text
    );
}

#[test]
fn guarded_sse_print_preserves_real_expression_and_symbol_spans() {
    for bits in [32, 64] {
        for width in [4, 8] {
            assert_scope_and_spans(bits, width);
        }
    }
}

#[test]
fn sse_wrapper_is_never_partial_at_the_print_cap_boundary() {
    let leaf = sse_leaf(64, 8);
    let full = leaf.capped(MAX_C_BYTES, None);
    assert_scope(&full, true);
    assert!(!budget_exhausted(&full), "{}", full.text);

    // The cap meters intermediate bytes before dead declarations are
    // pruned, so full.text.len() need not be the exact-fit cap.
    let (mut short, mut fit) = (0, MAX_C_BYTES);
    while fit - short > 1 {
        let mid = short + (fit - short) / 2;
        if budget_exhausted(&leaf.capped(mid, None)) {
            short = mid;
        } else {
            fit = mid;
        }
    }
    assert_eq!(leaf.capped(fit, None), full, "exact successful cap {fit}");
    let truncated = leaf.capped(fit - 1, None);
    assert!(budget_exhausted(&truncated), "one byte below {fit}:\n{}", truncated.text);
    assert!(truncated.text.contains("печать C прервана"), "{}", truncated.text);
    let guarded = truncated.text.contains(PUSH);
    assert_scope(&truncated, guarded);
    for span in &truncated.spans {
        slice_at(&truncated, span.line, span.col_start, span.col_end);
    }
    for span in &truncated.symbols {
        slice_at(&truncated, span.line, span.col_start, span.col_end);
    }
}

#[test]
fn x87_fsqrt_alone_does_not_get_an_sse_scope() {
    let ssa = build(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.fld(qword_ptr(ecx))?;
        a.fsqrt()?;
        a.fstp(qword_ptr(ecx))?;
        a.ret()
    });
    assert!(precision(&ssa).is_some_and(|d| d.kind == DiagnosticKind::Precision));
    let c = Render::from_machine(&ssa, 32).capped(MAX_C_BYTES, None);
    let body = c.text.split_once("sqrt_leaf(").expect("rendered x87 leaf").1;
    assert!(body.contains("sqrt("), "fixture FSQRT must reach C:\n{}", c.text);
    assert_scope(&c, false);
    assert!(!body.contains("_mm_sqrt_"), "{}", c.text);
}

#[test]
fn a_named_crt_sqrt_import_call_does_not_get_an_sse_scope() {
    // At the C-printer boundary, an IAT reference is a load from a known
    // slot plus the caller-supplied import name. It is not a scalar FP node.
    let mut high = HighFunc::empty();
    let id = BlockId::after([]);
    high.entry = Some(id);
    let slot = high.intern(ExprKind::Const { value: CRT_SLOT, size: 8 });
    let target = high.intern(ExprKind::Load {
        addr: slot,
        size: 8,
        class: AliasClass::Global { addr: CRT_SLOT },
    });
    let arg = high.intern(ExprKind::Const { value: 0x4000_0000_0000_0000, size: 8 });
    high.blocks.push(HighBlock {
        id,
        start: ORIGIN,
        end: ORIGIN + 7,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Call {
                target: CallTarget::Indirect(target),
                args: vec![arg],
                ret: None,
                addr: ORIGIN,
            },
            Stmt::Return { val: None, addr: ORIGIN + 6 },
        ],
    });
    let imports = BTreeMap::from([(CRT_SLOT, "sqrt".into())]);
    let c = Render::new(high, Signature::bottom(&Abi::for_bits(64)), 64)
        .capped(MAX_C_BYTES, Some(&imports));
    let body = c.text.split_once("sqrt_leaf(").expect("rendered CRT caller").1;
    assert!(body.contains("sqrt("), "fixture must be a named real call:\n{}", c.text);
    assert!(c.symbols.iter().any(|s| s.symbol == Symbol::Import(CRT_SLOT)), "{}", c.text);
    assert_scope(&c, false);
    assert!(!body.contains("_mm_sqrt_"), "{}", c.text);
}
