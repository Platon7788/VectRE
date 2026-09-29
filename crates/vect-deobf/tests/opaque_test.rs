//! Opaque: `x*(x+1)` чётно → живая рука `x+5`, мёртвая с `0x5A5A` недостижима.

use iced_x86::code_asm::*;
use rustc_hash::FxHashMap;
use vect_analysis::oracle2::{self, seed_machine};
use vect_analysis::{CodeSource, build_ssa_with_purges, lift_function, recover_cfg, run_passes};
use vect_decomp::high::{ExprId, ExprKind, HighFunc, Stmt, build_high};
use vect_decomp::{Abi, Budget, Frame, Meter, Profile, Signature, eval_high};
use vect_disasm::Disassembler;
use vect_ir::ImageHashMap;
use vect_ir::{SsaFunc, Varnode};
use vect_lift::x86::X86Lifter;
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

const STATES: usize = 8;
const ORIGIN: u64 = 0x1_4000_1000;
const RAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };
const JUNK: u64 = 0x5A5A;

struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

fn build(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    assert!(lifted.is_complete(), "{:?}", lifted.refused);
    let mut ssa = build_ssa_with_purges(&lifted, &cfg, &lifter.layout(), &ImageHashMap::default())
        .expect("builds");
    run_passes(&mut ssa);
    ssa.validate().expect("valid SSA");
    ssa
}

fn budget() -> Budget {
    Budget::deterministic(Profile::Default)
}

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn deobf(high: &mut HighFunc, ssa: &SsaFunc) -> Vec<vect_decomp::Diagnostic> {
    let mut meter = Meter::new(budget());
    vect_deobf::deobf(high, ssa, None, &mut meter)
}

fn run_pair(
    ssa: &SsaFunc,
    high: &HighFunc,
    st: &vect_vir_interp::states::State,
) -> (Result<Stop, InterpError>, Result<Stop, InterpError>, Machine, Machine) {
    let mut m_ssa = seed_machine(st, 64, None);
    let mut m_high = seed_machine(st, 64, None);
    let ssa_stop = m_ssa.run_ssa(ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
    let high_stop = eval_high(&mut m_high, high, ssa.entry_addr, ssa.end);
    (ssa_stop, high_stop, m_ssa, m_high)
}

fn agree_on_eight(ssa: &SsaFunc, high: &HighFunc) {
    let mut compared = 0;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(ssa, high, st);
        assert_eq!(ssa_stop, high_stop, "состояние #{i}: Stop SSA={ssa_stop:?} High={high_stop:?}");
        let (Ok(_), Ok(_)) = (&ssa_stop, &high_stop) else { continue };
        compared += 1;
        let ssa_rax = m_ssa.read(&RAX).expect("rax ssa");
        let high_rax = m_high.read(&RAX).expect("rax high");
        assert_eq!(ssa_rax, high_rax, "состояние #{i}: RAX SSA {ssa_rax:#x} High {high_rax:#x}");
    }
    // Все состояния кончились ошибкой — регистры не сверены ни разу (RV-F1).
    assert!(compared > 0, "no state ran to the end: nothing compared");
}

fn reachable_ids(high: &HighFunc) -> FxHashMap<vect_ir::BlockId, ()> {
    use std::collections::VecDeque;
    let mut seen = FxHashMap::default();
    let Some(entry) = high.entry else {
        return seen;
    };
    let mut q = VecDeque::new();
    q.push_back(entry);
    while let Some(id) = q.pop_front() {
        if seen.insert(id, ()).is_some() {
            continue;
        }
        if let Some(b) = high.blocks.iter().find(|b| b.id == id) {
            for &s in &b.succs {
                q.push_back(s);
            }
        }
    }
    seen
}

fn expr_has_const(high: &HighFunc, id: vect_decomp::ExprId, want: u64) -> bool {
    match high.expr(id) {
        ExprKind::Const { value, .. } => *value == want,
        ExprKind::Op { args, .. } => args.iter().any(|&a| expr_has_const(high, a, want)),
        ExprKind::Load { addr, .. } => expr_has_const(high, *addr, want),
        ExprKind::Var(_) => false,
    }
}

fn dump_expr(high: &HighFunc, id: ExprId) -> String {
    match high.expr(id) {
        ExprKind::Const { value, size } => format!("C{value:#x}:{size}"),
        ExprKind::Var(v) => format!("Var({})", high.vars[v.index()].name),
        ExprKind::Op { code, args, size } => {
            let inner: Vec<String> = args.iter().map(|&a| dump_expr(high, a)).collect();
            format!("{code:?}:{size}({})", inner.join(", "))
        }
        ExprKind::Load { addr, size, .. } => format!("Load:{size}({})", dump_expr(high, *addr)),
    }
}

fn dump_high(high: &HighFunc) -> String {
    let mut out = String::new();
    for b in &high.blocks {
        out.push_str(&format!("block {:?} {:#x} succs={:?}\n", b.id, b.start, b.succs));
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    out.push_str(&format!(
                        "  {} = {}\n",
                        high.vars[dst.index()].name,
                        dump_expr(high, *src)
                    ));
                }
                Stmt::Branch { cond, taken, fall, .. } => {
                    let c = cond.map(|e| dump_expr(high, e)).unwrap_or_else(|| "uncond".into());
                    out.push_str(&format!("  cbranch {c} taken={taken:?} fall={fall:?}\n"));
                }
                Stmt::Return { val, .. } => {
                    let v = val.map(|e| dump_expr(high, e)).unwrap_or_else(|| "-".into());
                    out.push_str(&format!("  return {v}\n"));
                }
                other => out.push_str(&format!("  {other:?}\n")),
            }
        }
    }
    out
}

fn reachable_has_const(high: &HighFunc, want: u64) -> bool {
    let live = reachable_ids(high);
    high.blocks.iter().filter(|b| live.contains_key(&b.id)).any(|b| {
        b.stmts.iter().any(|s| match s {
            Stmt::Assign { src, .. } => expr_has_const(high, *src, want),
            Stmt::Store { addr, val, .. } => {
                expr_has_const(high, *addr, want) || expr_has_const(high, *val, want)
            }
            Stmt::Call { args, .. } => args.iter().any(|&a| expr_has_const(high, a, want)),
            Stmt::Branch { cond: Some(c), .. } => expr_has_const(high, *c, want),
            Stmt::Return { val: Some(v), .. } => expr_has_const(high, *v, want),
            _ => false,
        })
    })
}

/// Синтетика MSVC `% 2`: `cdq`/`and 1`/`xor`/`sub`. Живая рука `x+5`.
#[test]
fn consecutive_product_mod2_keeps_x_plus_5_and_drops_junk() {
    let ssa = build(|a| {
        let mut junk = a.create_label();
        let mut done = a.create_label();
        a.mov(eax, ecx)?;
        a.add(eax, 1i32)?;
        a.imul_2(eax, ecx)?;
        a.cdq()?;
        a.and(eax, 1i32)?;
        a.xor(eax, edx)?;
        a.sub(eax, edx)?;
        a.test(eax, eax)?;
        a.jne(junk)?;
        a.mov(eax, ecx)?;
        a.add(eax, 5i32)?;
        a.jmp(done)?;
        a.set_label(&mut junk)?;
        a.xor(ecx, 0x5A5Ai32)?;
        a.imul_3(ecx, ecx, 7i32)?;
        a.mov(eax, ecx)?;
        a.sub(eax, 13i32)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    assert!(reachable_has_const(&high, JUNK), "до deobf junk жив");
    let diags = deobf(&mut high, &ssa);
    assert!(
        diags.iter().any(|d| {
            d.kind == vect_decomp::DiagnosticKind::OpaquePredicate
                && d.message.contains("recovered")
        }),
        "diags={diags:?}\n{}",
        dump_high(&high)
    );
    assert!(!reachable_has_const(&high, JUNK), "мёртвая рука с 0x5A5A достижима");
    agree_on_eight(&ssa, &high);
}

/// Недоказанный `x & 1` остаётся веткой.
#[test]
fn unproven_bit0_branch_stays_a_branch() {
    let ssa = build(|a| {
        let mut odd = a.create_label();
        let mut done = a.create_label();
        a.mov(eax, ecx)?;
        a.and(eax, 1i32)?;
        a.test(eax, eax)?;
        a.jne(odd)?;
        a.mov(eax, ecx)?;
        a.add(eax, 5i32)?;
        a.jmp(done)?;
        a.set_label(&mut odd)?;
        a.xor(ecx, 0x5A5Ai32)?;
        a.mov(eax, ecx)?;
        a.add(eax, 1i32)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let diags = deobf(&mut high, &ssa);
    assert!(
        !diags.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::OpaquePredicate),
        "{diags:?}"
    );
    assert!(
        high.blocks
            .iter()
            .any(|b| matches!(b.stmts.last(), Some(Stmt::Branch { cond: Some(_), .. }))),
        "ветка исчезла"
    );
    agree_on_eight(&ssa, &high);
}

fn opaque_folded(diags: &[vect_decomp::Diagnostic]) -> bool {
    diags.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::OpaquePredicate)
}

/// `n = x*(x+1)`, затем `% 2` шаблоном MSVC x86 `/Od` (`and 0x80000001` /
/// `jns` / `dec`/`or -2`/`inc`), `mutate` правит форму; `test eax, eax;
/// jne junk`.
fn msvc32_rem2(mutate: u8) -> SsaFunc {
    build(|a| {
        let mut join = a.create_label();
        let mut junk = a.create_label();
        let mut done = a.create_label();
        a.mov(eax, ecx)?;
        a.add(eax, 1i32)?;
        a.imul_2(eax, ecx)?;
        match mutate {
            // Путь развилка → join несёт не `t`: `t` в edx, в eax — 7.
            1 => {
                a.mov(edx, eax)?;
                a.and(edx, 0x8000_0001u32 as i32)?;
                a.mov(eax, 7i32)?;
                a.jns(join)?;
                a.mov(eax, edx)?;
            }
            // Отрицательное `t` идёт в join мимо правки (`js`, не `jns`).
            2 => {
                a.and(eax, 0x8000_0001u32 as i32)?;
                a.js(join)?;
            }
            _ => {
                a.and(eax, 0x8000_0001u32 as i32)?;
                a.jns(join)?;
            }
        }
        a.dec(eax)?;
        a.or(eax, -2i32)?;
        a.inc(eax)?;
        a.set_label(&mut join)?;
        a.test(eax, eax)?;
        a.jne(junk)?;
        a.mov(eax, ecx)?;
        a.add(eax, 5i32)?;
        a.jmp(done)?;
        a.set_label(&mut junk)?;
        a.xor(ecx, 0x5A5Ai32)?;
        a.mov(eax, ecx)?;
        a.set_label(&mut done)?;
        a.ret()
    })
}

/// Контроль: верный шаблон MSVC x86 `% 2` доказывается.
#[test]
fn msvc32_rem2_of_a_consecutive_product_is_proven() {
    let ssa = msvc32_rem2(0);
    let mut high = from_ssa(&ssa);
    let diags = deobf(&mut high, &ssa);
    assert!(opaque_folded(&diags), "{diags:?}\n{}", dump_high(&high));
    assert!(!reachable_has_const(&high, JUNK), "мёртвая рука достижима");
    agree_on_eight(&ssa, &high);
}

/// RV-H (3): шаблон `% 2` проверял только правку, а не значение на пути
/// развилка → join и не направление перехода. Оба мутанта живы в `junk`.
#[test]
fn msvc32_rem2_mutants_are_not_proven() {
    for mutate in [1u8, 2] {
        let ssa = msvc32_rem2(mutate);
        let mut high = from_ssa(&ssa);
        let diags = deobf(&mut high, &ssa);
        assert!(!opaque_folded(&diags), "mutant {mutate}: {diags:?}\n{}", dump_high(&high));
        assert!(reachable_has_const(&high, JUNK), "mutant {mutate}: живая рука удалена");
        agree_on_eight(&ssa, &high);
    }
}

/// RV-H (3) на поднятом коде: `((x << (y & 31)) ^ x) & 1` — не всегда ноль
/// (`y = 1`, нечётный `x` — единица); ветка остаётся, `junk` жив.
#[test]
fn shl_by_cl_then_xor_keeps_both_arms() {
    let ssa = build(|a| {
        let mut junk = a.create_label();
        let mut done = a.create_label();
        a.mov(eax, ecx)?;
        a.mov(r9d, ecx)?;
        a.mov(ecx, edx)?;
        a.shl(eax, cl)?;
        a.xor(eax, r9d)?;
        a.test(al, 1i32)?;
        a.jne(junk)?;
        a.mov(eax, r9d)?;
        a.add(eax, 5i32)?;
        a.jmp(done)?;
        a.set_label(&mut junk)?;
        a.xor(r9d, 0x5A5Ai32)?;
        a.mov(eax, r9d)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let diags = deobf(&mut high, &ssa);
    assert!(!opaque_folded(&diags), "{diags:?}\n{}", dump_high(&high));
    assert!(reachable_has_const(&high, JUNK), "живая рука удалена");
    agree_on_eight(&ssa, &high);
}
