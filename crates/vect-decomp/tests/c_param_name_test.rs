//! A C parameter name `aN` means the parameter's entry value and nothing
//! else: a class the loop reassigns is a local, a reload of a written
//! argument slot is no parameter, a Win64 home slot holds no parameter at
//! entry, and the printed C never assigns `aN` ([`parameter_writes`]).
mod common;
use common::{Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::high::{AliasClass, CallTarget, ExprKind, HighBlock, HighFunc, Stmt};
use vect_decomp::{
    Abi, Confidence, DiagnosticKind, Param, ParamLoc, Region, Return, Signature, Structured,
    TypeHint, ValueKind, VarOrigin, analyze_frame, build_high, build_structure, emit_c,
    infer_signature, parameter_writes,
};
use vect_disasm::Disassembler;
use vect_ir::BlockId;
use vect_lift::x86::X86Lifter;

struct Out {
    text: String,
    diagnostics: Vec<vect_decomp::Diagnostic>,
    /// High variables named after a parameter.
    params: usize,
}

/// Full pipeline over `f`. Callers confirm the parameters in the database; a
/// lone function's inference only proposes them, and High names confirmed
/// ones only — so every inferred parameter is confirmed. `extra` adds
/// confirmed parameters inference cannot see (an unused register).
fn c_of(
    bits: u32,
    extra: &[Param],
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Out {
    let mut a = CodeAssembler::new(bits).unwrap();
    f(&mut a).unwrap();
    let bytes = a.assemble(origin(bits)).unwrap();
    let code = Slice { base: origin(bits), bytes };
    let dis = Disassembler::new(bits).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(bits);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    for p in extra {
        if !sig.params.iter().any(|q| q.index == p.index) {
            sig.params.push(p.clone());
        }
    }
    sig.params.sort_by_key(|p| p.index);
    for p in &mut sig.params {
        p.confidence = Confidence::Confirmed;
    }
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let params = high.vars.iter().filter(|v| matches!(v.origin, VarOrigin::Param { .. })).count();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, code.base, bits, None);
    Out { text: c.text, diagnostics: c.diagnostics, params }
}

fn assert_never_assigns_a_parameter(out: &Out) {
    let writes = parameter_writes(&out.text).expect("parses");
    assert!(writes.is_empty(), "{writes:?}\n{}", out.text);
    assert!(out.diagnostics.is_empty(), "{:?}\n{}", out.diagnostics, out.text);
}

fn reg_param(index: usize, reg: vect_ir::Varnode) -> Param {
    Param {
        index,
        loc: ParamLoc::Reg(reg),
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Confirmed,
    }
}

/// O1 at MSVC x86 /O2: `int f(int n) { int i = n; while (i < 100) i += k;
/// return i + n; }` — `n` loaded into ecx (the load read more than once,
/// High names it `a0`), ecx is the loop variable, and `n` is re-read from
/// its slot at the end. The loop class printed as `a0`, so the re-read
/// (`a0`, the bound slot) printed `a0 + a0`; the machine adds `i` and `n`.
#[test]
fn x86_a_loop_over_a_loaded_stack_parameter_is_a_local() {
    let out = c_of(32, &[], |a| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(esi)?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.mov(esi, 1)?;
        a.shl(esi, cl)?;
        a.set_label(&mut top)?;
        a.cmp(ecx, 100)?;
        a.jge(done)?;
        a.add(ecx, esi)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.add(eax, ecx)?;
        a.pop(esi)?;
        a.ret()
    });
    assert_never_assigns_a_parameter(&out);
    let t = &out.text;
    assert!(!t.contains("a0 + a0"), "{t}");
    // The loop variable starts as the parameter's load, under its own name.
    let init = t.lines().map(str::trim).find(|l| l.ends_with(" = a0;")).expect(t);
    let local = init.split(" = ").next().unwrap();
    assert!(t.contains(&format!("{local} = {local} + ")), "{t}");
    assert!(t.contains(&format!("+ {local};")), "{t}");
}

/// F1 at MSVC x86 /O2: the parameter stays in edx while its dead slot takes
/// a spill, and the spill is reloaded (`mov ecx, [esp+8]`, read twice). The
/// reload is the spill, not `a0`: High must not name it the parameter.
#[test]
fn x86_a_reload_of_a_written_argument_slot_is_not_the_parameter() {
    let out = c_of(32, &[], |a| {
        a.push(esi)?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.mov(ecx, edx)?;
        a.mov(esi, 1)?;
        a.shl(esi, cl)?;
        a.mov(dword_ptr(esp + 8), esi)?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.mov(eax, edx)?;
        a.shl(eax, cl)?;
        a.add(eax, ecx)?;
        a.add(eax, edx)?;
        a.pop(esi)?;
        a.ret()
    });
    assert_never_assigns_a_parameter(&out);
    assert_eq!(out.params, 0, "{}", out.text);
}

/// The parameter is loaded (and named `a0`) before MSVC reuses its slot as a
/// spill: the load reads the entry value, so `a0 = s4;` says nothing and is
/// not printed — and the later reload of the spill is a local.
#[test]
fn x86_a_load_before_the_slot_is_spilled_into_is_the_parameter() {
    let out = c_of(32, &[], |a| {
        a.push(esi)?;
        a.mov(ecx, dword_ptr(esp + 8))?;
        a.mov(esi, 1)?;
        a.shl(esi, cl)?;
        a.mov(dword_ptr(esp + 8), esi)?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.mov(eax, edx)?;
        a.shl(eax, cl)?;
        a.add(eax, edx)?;
        a.add(eax, ecx)?;
        a.pop(esi)?;
        a.ret()
    });
    assert_never_assigns_a_parameter(&out);
    assert_eq!(out.params, 1, "{}", out.text);
    assert!(out.text.contains("+ a0"), "{}", out.text);
}

/// x64: `rcx` is the loop variable (`while (n) { s += n; n >>= 1; }`). The
/// class held the parameter and printed `a0 = a0 >> 1`; it is a local
/// initialised from `a0`.
#[test]
fn x64_a_loop_over_a_register_parameter_is_a_local() {
    let out = c_of(64, &[reg_param(0, vect_decomp::abi::RCX)], |a| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.xor(eax, eax)?;
        a.set_label(&mut top)?;
        a.test(rcx, rcx)?;
        a.je(done)?;
        a.add(rax, rcx)?;
        a.shr(rcx, 1)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    assert_never_assigns_a_parameter(&out);
    let t = &out.text;
    assert!(t.lines().any(|l| l.trim().ends_with(" = a0;")), "{t}");
}

/// x64 stack parameter `a4` (`[rsp+40]` at entry), loaded into rbx, used as
/// the loop variable, and re-read from its slot: the O1 shape on Win64.
#[test]
fn x64_a_loop_over_a_loaded_stack_parameter_is_a_local() {
    let out = c_of(64, &[], |a| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(rbx)?;
        a.mov(rbx, qword_ptr(rsp + 48))?;
        a.mov(rcx, rbx)?;
        a.mov(edx, 1)?;
        a.shl(rdx, cl)?;
        a.set_label(&mut top)?;
        a.cmp(rbx, 100)?;
        a.jge(done)?;
        a.add(rbx, rdx)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.mov(rax, qword_ptr(rsp + 48))?;
        a.add(rax, rbx)?;
        a.pop(rbx)?;
        a.ret()
    });
    let writes = parameter_writes(&out.text).expect("parses");
    assert!(writes.is_empty(), "{writes:?}\n{}", out.text);
    let t = &out.text;
    assert!(!t.contains("a4 + a4"), "{t}");
}

/// A Win64 home slot holds nothing at entry: the callee spills into it. A
/// read of an unspilled home slot is no `a0` (it reads the caller's bytes),
/// and a slot's declaration is not initialised from the register parameter.
#[test]
fn x64_a_home_slot_is_not_the_register_parameter() {
    let home = vect_decomp::abi::RCX;
    let unspilled = c_of(64, &[reg_param(0, home)], |a| {
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.ret()
    });
    let t = &unspilled.text;
    assert!(!t.contains("return a0;") && !t.contains("= a0;"), "{t}");
    assert!(
        unspilled.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{t}",
        unspilled.diagnostics
    );
    let spilled = c_of(64, &[reg_param(0, home)], |a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.mov(rcx, 7i64)?;
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.ret()
    });
    let t = &spilled.text;
    assert!(!t.contains("uint64_t s8 = a0;"), "{t}");
    assert!(spilled.diagnostics.is_empty(), "{:?}\n{t}", spilled.diagnostics);
}

/// High named a load `a0` (its own check found no write first), but the
/// printer sees a store reach it: the load is a local under its own name,
/// never `a0 = s4;` (which would also be refused).
#[test]
fn a_parameter_load_the_printer_cannot_prove_unchanged_is_a_local() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    let mut h = HighFunc::empty();
    let hint = TypeHint::Unknown { size: 4 };
    let a0 = h.intern_var("a0".into(), hint, VarOrigin::Param { index: 0 });
    let addr = h.intern(ExprKind::Const { value: 0, size: 4 });
    let slot = AliasClass::Frame { offset: 4 };
    let load = h.intern(ExprKind::Load { addr, size: 4, class: slot });
    let seven = h.intern(ExprKind::Const { value: 7, size: 4 });
    let read = h.intern(ExprKind::Var(a0));
    let id = BlockId::after([]);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x40_1000,
        end: 0x40_1010,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Store { addr, val: seven, size: 4, class: slot, addr_insn: 0x40_1000 },
            Stmt::Assign { dst: a0, src: load, addr: 0x40_1004 },
            Stmt::Call {
                target: CallTarget::Direct(0x40_2000),
                args: vec![read],
                ret: None,
                addr: 0x40_1008,
            },
        ],
    });
    let mut tree = Structured::empty();
    tree.root = Some(tree.intern(Region::Leaf(id)));
    let c = emit_c(&h, &tree, &sig, 0x40_1000, 32, None);
    let writes = parameter_writes(&c.text).expect("parses");
    assert!(writes.is_empty(), "{writes:?}\n{}", c.text);
    assert!(c.text.contains("s4 = 7;"), "{}", c.text);
    let refused = c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::Refusal);
    assert!(!refused, "{:?}\n{}", c.diagnostics, c.text);
}

/// x86 with an EBP frame: the loop updates the argument slot itself
/// (`mov eax, [ebp+8]; …; mov [ebp+8], edx`). From the second iteration on
/// the loop head's load reads the store of the previous one, and the load
/// after the loop reads the last store: neither is `a0`. Each load is read
/// twice, the shape High names after the parameter when it may.
#[test]
fn x86_a_loop_carried_write_into_the_argument_slot_is_not_the_parameter() {
    let out = c_of(32, &[], |a| {
        let mut top = a.create_label();
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.mov(ecx, 10)?;
        a.set_label(&mut top)?;
        a.mov(eax, dword_ptr(ebp + 8))?;
        a.mov(edx, eax)?;
        a.add(edx, ecx)?;
        a.add(edx, eax)?;
        a.mov(dword_ptr(ebp + 8), edx)?;
        a.mov(eax, ecx)?;
        a.dec(ecx)?;
        a.jne(top)?;
        a.mov(edx, dword_ptr(ebp + 8))?;
        a.mov(eax, edx)?;
        a.imul_2(eax, edx)?;
        a.mov(edx, ecx)?;
        a.pop(ebp)?;
        a.ret()
    });
    assert_never_assigns_a_parameter(&out);
    let t = &out.text;
    assert_eq!(out.params, 0, "{t}");
    // `a0` appears only as the slot's entry value, never as a value read
    // inside or after the loop.
    let uses: Vec<&str> = t
        .lines()
        .skip_while(|l| !l.starts_with("uint32_t sub_"))
        .skip(1)
        .filter(|l| l.contains("a0"))
        .collect();
    assert!(uses.iter().all(|l| l.trim_end().ends_with("s4 = a0;")), "{uses:?}\n{t}");
    assert!(!t.contains("return a0;"), "{t}");
}

/// The printer binds a read-only argument slot to `aN` only while no
/// variable named `aN` is assigned anything else (`FrameUse::bind_params`
/// `reassigned`). Out of SSA keeps a parameter class whose one definition is
/// a load (it may be the parameter's own reload), so `a0 = <global>;`
/// reaches the printer: a later read of the slot is the slot (`s4`), not
/// `a0`, which by then would mean the global. The assignment itself is
/// refused ([`parameter_writes`]).
#[test]
fn a_reassigned_parameter_variable_keeps_its_slot_unbound() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    let mut h = HighFunc::empty();
    let hint = TypeHint::Unknown { size: 4 };
    let a0 = h.intern_var("a0".into(), hint, VarOrigin::Param { index: 0 });
    let addr = h.intern(ExprKind::Const { value: 0, size: 4 });
    let slot = AliasClass::Frame { offset: 4 };
    let load = h.intern(ExprKind::Load { addr, size: 4, class: slot });
    let global = h.intern(ExprKind::Const { value: 0x40_5000, size: 4 });
    let class = AliasClass::Global { addr: 0x40_5000 };
    let other = h.intern(ExprKind::Load { addr: global, size: 4, class });
    let read = h.intern(ExprKind::Var(a0));
    let id = BlockId::after([]);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x40_1000,
        end: 0x40_1010,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Assign { dst: a0, src: other, addr: 0x40_1000 },
            Stmt::Call {
                target: CallTarget::Direct(0x40_2000),
                args: vec![load],
                ret: None,
                addr: 0x40_1004,
            },
            Stmt::Call {
                target: CallTarget::Direct(0x40_3000),
                args: vec![read],
                ret: None,
                addr: 0x40_1008,
            },
        ],
    });
    let mut tree = Structured::empty();
    tree.root = Some(tree.intern(Region::Leaf(id)));
    let c = emit_c(&h, &tree, &sig, 0x40_1000, 32, None);
    let t = &c.text;
    let first = t.lines().find(|l| l.contains("  sub_402000(")).expect(t);
    assert!(first.contains("(s4)"), "{t}");
    let refused = c.diagnostics.iter().any(|d| {
        d.kind == DiagnosticKind::Refusal && d.message.contains("параметру присваивается")
    });
    assert!(refused, "{:?}\n{t}", c.diagnostics);
}

/// A Win64 home slot read at two overlapping widths lives in byte storage:
/// its storage is not initialised from the register parameter (the callee
/// has not spilled into it), so both reads stay undefined.
#[test]
fn x64_a_memory_backed_home_slot_is_not_initialised_from_the_parameter() {
    let out = c_of(64, &[reg_param(0, vect_decomp::abi::RCX)], |a| {
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.movzx(edx, byte_ptr(rsp + 9))?;
        a.add(rax, rdx)?;
        a.ret()
    });
    let t = &out.text;
    assert!(t.contains("__vect_frame_load"), "home slot must be byte storage:\n{t}");
    assert!(!t.contains("__vect_frame_store8(__vect_frame_s8") && !t.contains(", a0)"), "{t}");
    assert!(
        out.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{t}",
        out.diagnostics
    );
}

/// The printer's own check of a loop-carried write (`FrameUse::pristine`):
/// High named the loop head's load `a0`, but the store at the end of the
/// loop body reaches it through the back edge. From the second iteration on
/// the load reads that store, so it is a local, and the call reads it —
/// never `a0`.
#[test]
fn a_parameter_load_a_loop_carried_store_reaches_is_a_local() {
    let abi = Abi::for_bits(32);
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    let mut h = HighFunc::empty();
    let hint = TypeHint::Unknown { size: 4 };
    let a0 = h.intern_var("a0".into(), hint, VarOrigin::Param { index: 0 });
    let more = h.intern_var("v1".into(), hint, VarOrigin::Scratch);
    let addr = h.intern(ExprKind::Const { value: 0, size: 4 });
    let slot = AliasClass::Frame { offset: 4 };
    let load = h.intern(ExprKind::Load { addr, size: 4, class: slot });
    let seven = h.intern(ExprKind::Const { value: 7, size: 4 });
    let read = h.intern(ExprKind::Var(a0));
    let cond = h.intern(ExprKind::Var(more));
    let ids = [BlockId::after([])];
    let ids = [ids[0], BlockId::after(ids)];
    let ids = [ids[0], ids[1], BlockId::after(ids)];
    let bodies = [
        vec![Stmt::Branch { cond: None, taken: ids[1], fall: None, leave: None, addr: 0x40_1000 }],
        vec![
            Stmt::Assign { dst: a0, src: load, addr: 0x40_1010 },
            Stmt::Call {
                target: CallTarget::Direct(0x40_2000),
                args: vec![read],
                ret: Some(more),
                addr: 0x40_1014,
            },
            Stmt::Store { addr, val: seven, size: 4, class: slot, addr_insn: 0x40_1018 },
            Stmt::Branch {
                cond: Some(cond),
                taken: ids[1],
                fall: Some(ids[2]),
                leave: None,
                addr: 0x40_101c,
            },
        ],
        vec![Stmt::Return { val: None, addr: 0x40_1020 }],
    ];
    let edges: [(Vec<usize>, Vec<usize>); 3] =
        [(vec![], vec![1]), (vec![0, 1], vec![1, 2]), (vec![1], vec![])];
    for (i, stmts) in bodies.into_iter().enumerate() {
        h.blocks.push(HighBlock {
            id: ids[i],
            start: 0x40_1000 + i as u64 * 16,
            end: 0x40_100f + i as u64 * 16,
            preds: edges[i].0.iter().map(|&j| ids[j]).collect(),
            succs: edges[i].1.iter().map(|&j| ids[j]).collect(),
            stmts,
        });
    }
    h.entry = Some(ids[0]);
    let mut tree = Structured::empty();
    let head = tree.intern(Region::Leaf(ids[0]));
    let body = tree.intern(Region::Leaf(ids[1]));
    let looped = tree.intern(Region::DoWhile { cond, body });
    let tail = tree.intern(Region::Leaf(ids[2]));
    let done = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::Seq(vec![head, looped, tail, done])));
    let c = emit_c(&h, &tree, &sig, 0x40_1000, 32, None);
    let t = &c.text;
    let writes = parameter_writes(t).expect("parses");
    assert!(
        writes.is_empty(),
        "{writes:?}
{t}"
    );
    let call = t.lines().find(|l| l.contains("sub_402000(")).expect(t);
    assert!(!call.contains("(a0)"), "{t}");
    assert!(t.lines().any(|l| l.trim().ends_with(" = s4;")), "{t}");
}
