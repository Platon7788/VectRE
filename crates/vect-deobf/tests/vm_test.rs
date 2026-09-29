//! VM: байткод PUSH/ADD/MUL/RET → `(x+2)*3`; дырка в страницах не recovered.

use rustc_hash::FxHashSet;
use smallvec::smallvec;
use vect_analysis::CodeSource;
use vect_decomp::high::{
    AliasClass, CallTarget, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin,
};
use vect_decomp::{Budget, DiagnosticKind, Meter, Profile};
use vect_ir::{BlockId, OpCode, RegisterLayout, SsaFunc, Varnode};

const BYTECODE: u64 = 0x1_4000_B220;
const CODE: [u8; 7] = [0, 2, 1, 0, 3, 2, 5];
/// Таблица переходов диспетчера сразу за байткодом: `jmp [TABLE + op*4]`.
const TABLE: u64 = BYTECODE + 0x10;
/// Вызов в эпилоге (проверка кадра).
const EPILOGUE_CALL: u64 = 0x1_4000_7000;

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

    fn is_executable(&self, _addr: u64) -> bool {
        false
    }

    /// Таблица и байткод — в неизменяемой памяти (`.rdata`/`.text`).
    fn is_read_only(&self, _addr: u64, _len: u64) -> bool {
        true
    }
}

struct Hole;

impl CodeSource for Hole {
    fn bytes_at(&self, _addr: u64, _len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        None
    }

    fn is_executable(&self, _addr: u64) -> bool {
        false
    }
}

fn dummy_ssa() -> SsaFunc {
    let layout = RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]);
    SsaFunc::new(layout, BlockId::after([]), 0, 1)
}

fn budget() -> Budget {
    Budget::deterministic(Profile::Default)
}

fn apply(high: &mut HighFunc, code: Option<&dyn CodeSource>) -> Vec<vect_decomp::Diagnostic> {
    let ssa = dummy_ssa();
    let mut meter = Meter::new(budget());
    vect_deobf::deobf(high, &ssa, code, &mut meter)
}

fn ids(n: usize) -> Vec<BlockId> {
    let mut id = BlockId::after([]);
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(id);
        id = id.next();
    }
    v
}

fn br(taken: BlockId, at: u64) -> Stmt {
    Stmt::Branch { cond: None, taken, fall: None, leave: None, addr: at }
}

fn ret(h: &mut HighFunc, at: u64) -> Stmt {
    let z = h.intern(ExprKind::Const { value: 0, size: 8 });
    Stmt::Return { val: Some(z), addr: at }
}

fn push(
    h: &mut HighFunc,
    id: BlockId,
    start: u64,
    succs: Vec<BlockId>,
    preds: Vec<BlockId>,
    stmts: Vec<Stmt>,
) {
    h.blocks.push(HighBlock { id, start, end: start + 0x10, succs, preds, stmts });
}

fn scaled(h: &mut HighFunc) -> vect_decomp::ExprId {
    let sp = h.intern(ExprKind::Const { value: 0x100, size: 8 });
    let idx = h.intern_var("idx".to_owned(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let idx_e = h.intern(ExprKind::Var(idx));
    let two = h.intern(ExprKind::Const { value: 2, size: 8 });
    let sh = h.intern(ExprKind::Op { code: OpCode::IntLeft, args: smallvec![idx_e, two], size: 8 });
    let sum = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![sp, sh], size: 8 });
    let off = h.intern(ExprKind::Const { value: 16, size: 8 });
    h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![sum, off], size: 8 })
}

fn stack_load(h: &mut HighFunc) -> vect_decomp::ExprId {
    let addr = scaled(h);
    h.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown })
}

/// `code[pc]`: байт байткода по счётчику `pc`.
fn byte_load(h: &mut HighFunc, pc: VarId) -> vect_decomp::ExprId {
    let base = h.intern(ExprKind::Const { value: BYTECODE, size: 8 });
    let pc_e = h.intern(ExprKind::Var(pc));
    let addr =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![base, pc_e], size: 8 });
    h.intern(ExprKind::Load { addr, size: 1, class: AliasClass::Global { addr: BYTECODE } })
}

/// `pc = pc + 1`.
fn pc_step(h: &mut HighFunc, pc: VarId, at: u64) -> Stmt {
    let pc_e = h.intern(ExprKind::Var(pc));
    let one = h.intern(ExprKind::Const { value: 1, size: 4 });
    let src = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![pc_e, one], size: 4 });
    Stmt::Assign { dst: pc, src, addr: at }
}

fn vm_high() -> (HighFunc, Vec<BlockId>) {
    let id = ids(10);
    let mut h = HighFunc::empty();
    h.entry = Some(id[0]);
    h.intern_var("a0".to_owned(), TypeHint::Unknown { size: 4 }, VarOrigin::Param { index: 0 });
    h.intern_var("ret".to_owned(), TypeHint::Unknown { size: 4 }, VarOrigin::LiveOut { slot: 0 });
    push(&mut h, id[0], 0x100, vec![id[1]], vec![], vec![br(id[1], 0x108)]);
    // Счётчик байткода: `PUSH` двигает его за операнд, общий хвост
    // хендлеров — за опкод.
    let pc = h.intern_var("pc".to_owned(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let op = byte_load(&mut h, pc);
    let wide = h.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![op], size: 8 });
    let four = h.intern(ExprKind::Const { value: 4, size: 8 });
    let tidx =
        h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![wide, four], size: 8 });
    let tbase = h.intern(ExprKind::Const { value: TABLE, size: 8 });
    let taddr =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![tbase, tidx], size: 8 });
    let dest = h.intern(ExprKind::Load {
        addr: taddr,
        size: 4,
        class: AliasClass::Global { addr: TABLE },
    });
    let disp_ret = Stmt::JumpInd { target: dest, addr: 0x128 };
    push(&mut h, id[1], 0x120, id[2..8].to_vec(), vec![id[0], id[8]], vec![disp_ret]);
    let byte = byte_load(&mut h, pc);
    let st_addr = scaled(&mut h);
    let operand = pc_step(&mut h, pc, 0x134);
    push(
        &mut h,
        id[2],
        0x130,
        vec![id[8]],
        vec![id[1]],
        vec![
            Stmt::Store {
                addr: st_addr,
                val: byte,
                size: 4,
                class: AliasClass::Unknown,
                addr_insn: 0x130,
            },
            operand,
            br(id[8], 0x138),
        ],
    );
    let a = stack_load(&mut h);
    let b = stack_load(&mut h);
    let add = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![a, b], size: 4 });
    let add_addr = scaled(&mut h);
    push(
        &mut h,
        id[3],
        0x140,
        vec![id[8]],
        vec![id[1]],
        vec![
            Stmt::Store {
                addr: add_addr,
                val: add,
                size: 4,
                class: AliasClass::Unknown,
                addr_insn: 0x140,
            },
            br(id[8], 0x148),
        ],
    );
    let ma = stack_load(&mut h);
    let mb = stack_load(&mut h);
    let mul = h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![ma, mb], size: 4 });
    let mul_addr = scaled(&mut h);
    push(
        &mut h,
        id[4],
        0x150,
        vec![id[8]],
        vec![id[1]],
        vec![
            Stmt::Store {
                addr: mul_addr,
                val: mul,
                size: 4,
                class: AliasClass::Unknown,
                addr_insn: 0x150,
            },
            br(id[8], 0x158),
        ],
    );
    let sa = stack_load(&mut h);
    let sb = stack_load(&mut h);
    let sub = h.intern(ExprKind::Op { code: OpCode::IntSub, args: smallvec![sa, sb], size: 4 });
    let sub_addr = scaled(&mut h);
    push(
        &mut h,
        id[5],
        0x160,
        vec![id[8]],
        vec![id[1]],
        vec![
            Stmt::Store {
                addr: sub_addr,
                val: sub,
                size: 4,
                class: AliasClass::Unknown,
                addr_insn: 0x160,
            },
            br(id[8], 0x168),
        ],
    );
    let dup_src = stack_load(&mut h);
    let dup_addr = scaled(&mut h);
    push(
        &mut h,
        id[6],
        0x170,
        vec![id[8]],
        vec![id[1]],
        vec![
            Stmt::Store {
                addr: dup_addr,
                val: dup_src,
                size: 4,
                class: AliasClass::Unknown,
                addr_insn: 0x170,
            },
            br(id[8], 0x178),
        ],
    );
    push(&mut h, id[7], 0x180, vec![id[9]], vec![id[1]], vec![br(id[9], 0x188)]);
    let next = pc_step(&mut h, pc, 0x190);
    push(
        &mut h,
        id[8],
        0x190,
        vec![id[1]],
        vec![id[2], id[3], id[4], id[5], id[6]],
        vec![next, br(id[1], 0x194)],
    );
    // Эпилог: проверка кадра — вызов, который перепись обязана сохранить.
    let ep = ret(&mut h, 0x1a8);
    let check = Stmt::Call {
        target: CallTarget::Direct(EPILOGUE_CALL),
        args: vec![],
        ret: None,
        addr: 0x1a4,
    };
    push(&mut h, id[9], 0x1a0, vec![], vec![id[7]], vec![check, ep]);
    (h, id)
}

/// Байткод и за ним таблица опкодов: опкод `i` — хендлер по адресу
/// `0x130 + i·0x10` (PUSH, ADD, MUL, SUB, DUP, RET).
fn pages() -> Slice {
    let mut bytes = CODE.to_vec();
    bytes.resize(0x10, 0);
    for i in 0..6u32 {
        bytes.extend_from_slice(&(0x130 + i * 0x10).to_le_bytes());
    }
    Slice { base: BYTECODE, bytes }
}

/// Байткод без таблицы опкодов.
fn bytecode_only() -> Slice {
    Slice { base: BYTECODE, bytes: CODE.to_vec() }
}

/// Выражение, записанное в регистр возврата на живом пути.
fn recovered_expr(high: &HighFunc) -> Option<vect_decomp::ExprId> {
    live_line(high).into_iter().rev().find_map(|id| {
        let b = high.blocks.iter().find(|b| b.id == id)?;
        b.stmts.iter().rev().find_map(|s| match s {
            Stmt::Assign { dst, src, .. }
                if matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot: 0 }) =>
            {
                Some(*src)
            }
            _ => None,
        })
    })
}

fn live_calls(high: &HighFunc) -> Vec<u64> {
    live_line(high)
        .into_iter()
        .filter_map(|id| high.blocks.iter().find(|b| b.id == id))
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match s {
            Stmt::Call { target: CallTarget::Direct(t), .. } => Some(*t),
            _ => None,
        })
        .collect()
}

fn is_x_plus_2_times_3(high: &HighFunc, e: vect_decomp::ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::IntZExt | OpCode::Copy | OpCode::SubPiece, args, .. }
            if !args.is_empty() =>
        {
            is_x_plus_2_times_3(high, args[0])
        }
        ExprKind::Op { code: OpCode::IntMult, args, .. } if args.len() == 2 => {
            (is_add2(high, args[0]) && is_const(high, args[1], 3))
                || (is_add2(high, args[1]) && is_const(high, args[0], 3))
        }
        _ => false,
    }
}

fn is_add2(high: &HighFunc, e: vect_decomp::ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: OpCode::IntZExt | OpCode::Copy | OpCode::SubPiece, args, .. }
            if !args.is_empty() =>
        {
            is_add2(high, args[0])
        }
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            (is_param(high, args[0]) && is_const(high, args[1], 2))
                || (is_param(high, args[1]) && is_const(high, args[0], 2))
        }
        _ => false,
    }
}

fn is_param(high: &HighFunc, e: vect_decomp::ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Var(v) => matches!(high.vars[v.index()].origin, VarOrigin::Param { index: 0 }),
        ExprKind::Op { code: OpCode::IntZExt | OpCode::Copy | OpCode::SubPiece, args, .. }
            if !args.is_empty() =>
        {
            is_param(high, args[0])
        }
        _ => false,
    }
}

fn is_const(high: &HighFunc, e: vect_decomp::ExprId, want: u64) -> bool {
    match high.expr(e) {
        ExprKind::Const { value, .. } => *value == want,
        ExprKind::Op { code: OpCode::IntZExt | OpCode::Copy | OpCode::SubPiece, args, .. }
            if !args.is_empty() =>
        {
            is_const(high, args[0], want)
        }
        _ => false,
    }
}

fn live_line(high: &HighFunc) -> Vec<BlockId> {
    let mut cur = high.entry.expect("entry");
    let mut out = vec![cur];
    let mut seen = FxHashSet::default();
    seen.insert(cur);
    while let Some(b) = high.blocks.iter().find(|b| b.id == cur) {
        match b.succs.as_slice() {
            [s] if seen.insert(*s) => {
                cur = *s;
                out.push(cur);
            }
            _ => break,
        }
    }
    out
}

#[test]
fn trap_vm_shape_recovers_x_plus_2_times_3() {
    let (mut high, id) = vm_high();
    let pages = pages();
    let diags = apply(&mut high, Some(&pages));
    assert!(
        diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::VmDispatcher && d.message.contains("recovered")),
        "diags={diags:?}"
    );
    let expr = recovered_expr(&high).expect("return");
    assert!(is_x_plus_2_times_3(&high, expr), "expr not (x+2)*3");
    let disp = high.blocks.iter().find(|b| b.id == id[1]).expect("disp");
    assert!(disp.succs.is_empty() && disp.stmts.is_empty(), "dispatcher still live");
    // Вход → новый блок с результатом → эпилог; вызов эпилога на месте
    // (RV-H, находка 10: раньше вход сразу возвращал, эпилог выпадал).
    let line = live_line(&high);
    assert_eq!(line.len(), 3, "{line:?}");
    assert_eq!((line[0], line[2]), (id[0], id[9]));
    assert_eq!(live_calls(&high), vec![EPILOGUE_CALL]);
    assert!(
        high.vars.iter().all(|v| v.name != "pc" && v.name != "idx"),
        "dispatcher locals survived DCE: {:?}",
        high.vars.iter().map(|v| &v.name).collect::<Vec<_>>()
    );
}

#[test]
fn missing_bytecode_keeps_dispatcher() {
    let (mut high, id) = vm_high();
    let diags = apply(&mut high, Some(&Hole));
    assert!(
        !diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::VmDispatcher && d.message.contains("recovered")),
        "claimed recovered: {diags:?}"
    );
    let disp = high.blocks.iter().find(|b| b.id == id[1]).expect("disp");
    assert_eq!(disp.succs.len(), 6, "dispatcher succs {:?}", disp.succs);
}

#[test]
fn return_without_vm_is_untouched() {
    let mut high = HighFunc::empty();
    let id = BlockId::after([]);
    high.entry = Some(id);
    let z = high.intern(ExprKind::Const { value: 1, size: 4 });
    high.blocks.push(HighBlock {
        id,
        start: 0x100,
        end: 0x108,
        succs: vec![],
        preds: vec![],
        stmts: vec![Stmt::Return { val: Some(z), addr: 0x100 }],
    });
    let pages = pages();
    let diags = apply(&mut high, Some(&pages));
    assert!(!diags.iter().any(|d| d.kind == DiagnosticKind::VmDispatcher), "{diags:?}");
    assert_eq!(high.blocks[0].stmts.len(), 1);
}

/// DEOBF-3: без таблицы опкодов соответствие «опкод → хендлер» не доказано —
/// функция не переписывается (раньше опкоды раздавались хендлерам по
/// порядку адресов), подозрение названо диагностикой.
#[test]
fn without_an_opcode_table_the_vm_is_only_suspected() {
    let (mut high, id) = vm_high();
    let before = high.clone();
    let code = bytecode_only();
    let diags = apply(&mut high, Some(&code));
    assert!(
        !diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::VmDispatcher && d.message.contains("recovered")),
        "claimed recovered: {diags:?}"
    );
    assert!(
        diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::VmDispatcher && d.message.contains("suspected")),
        "{diags:?}"
    );
    assert_eq!(high.blocks, before.blocks);
    let disp = high.blocks.iter().find(|b| b.id == id[1]).expect("disp");
    assert_eq!(disp.succs.len(), 6);
}

/// Те же байты, но в записываемой памяти (`.data`): программа могла их
/// переписать до чтения.
struct Writable<'a>(&'a dyn CodeSource);

impl CodeSource for Writable<'_> {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.0.bytes_at(addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        self.0.is_executable(addr)
    }
}

/// RV-H (4): байткод и таблица опкодов в записываемой памяти — программа
/// могла их переписать: не переписывается, подозрение названо.
#[test]
fn a_vm_in_writable_memory_is_only_suspected() {
    let (mut high, _) = vm_high();
    let before = high.clone();
    let pages = pages();
    let diags = apply(&mut high, Some(&Writable(&pages)));
    assert!(
        diags.iter().any(|d| d.kind == DiagnosticKind::VmDispatcher
            && d.message.contains("suspected")
            && d.message.contains("writable memory")),
        "{diags:?}"
    );
    assert!(!diags.iter().any(|d| d.message.contains("recovered")), "{diags:?}");
    assert_eq!(high.blocks, before.blocks);
}

/// RV-H (10): вызов внутри хендлера перепись унесла бы с машиной — такая
/// перепись не делается, подозрение названо.
#[test]
fn a_call_inside_a_handler_is_not_dropped() {
    let (mut high, id) = vm_high();
    let add = high.blocks.iter_mut().find(|b| b.id == id[3]).expect("add handler");
    add.stmts.insert(
        0,
        Stmt::Call {
            target: CallTarget::Direct(0x1_4000_8000),
            args: vec![],
            ret: None,
            addr: 0x140,
        },
    );
    let before = high.clone();
    let diags = apply(&mut high, Some(&pages()));
    assert!(!diags.iter().any(|d| d.message.contains("recovered")), "{diags:?}");
    assert!(
        diags.iter().any(|d| d.message.contains("suspected") && d.message.contains("has a call")),
        "{diags:?}"
    );
    assert_eq!(high.blocks, before.blocks);
}

/// RV-H (36): у функции нет параметра 0 ни в High, ни в сигнатуре — `a0`
/// не выдумывается, перепись не делается, переменных не прибавилось.
#[test]
fn no_parameter_zero_means_no_rewrite_and_no_phantom_a0() {
    let (mut high, _) = vm_high();
    for v in &mut high.vars {
        if matches!(v.origin, VarOrigin::Param { index: 0 }) {
            v.origin = VarOrigin::Scratch;
        }
    }
    let before = high.clone();
    let diags = apply(&mut high, Some(&pages()));
    assert!(!diags.iter().any(|d| d.message.contains("recovered")), "{diags:?}");
    assert_eq!(high, before, "High changed without a rewrite");
    assert!(!high.vars.iter().any(|v| matches!(v.origin, VarOrigin::Param { index: 0 })));
}

/// RV-H (9): бюджет, кончившийся на любом шаге, оставляет High исходным
/// или переписанным целиком — не переписанным наполовину без сверки.
#[test]
fn an_exhausted_budget_never_leaves_a_half_done_rewrite() {
    let (original, _) = vm_high();
    let ssa = dummy_ssa();
    let full = Budget::deterministic(Profile::Default);
    for ops in 0..400u64 {
        let mut high = original.clone();
        let mut meter = Meter::new(Budget { ops, ..full });
        let diags = vect_deobf::deobf(&mut high, &ssa, Some(&pages()), &mut meter);
        let recovered = diags.iter().any(|d| d.message.contains("recovered"));
        if !recovered {
            assert_eq!(high, original, "ops={ops}: {diags:?}");
        }
    }
}

/// H1c: индекс таблицы — байт из образа, но не по счётчику (`pc` нигде не
/// двигается): это таблица индексов двухуровневого `switch` MSVC (lua
/// `lua_rawlen`, `basicgetobjname`), а не байткод. Машиной не называется —
/// ни «recovered», ни «suspected».
#[test]
fn a_fetch_index_that_is_not_a_counter_is_not_a_vm() {
    let (mut high, _) = vm_high();
    for b in &mut high.blocks {
        b.stmts.retain(|s| !matches!(s, Stmt::Assign { .. }));
    }
    let before = high.clone();
    let diags = apply(&mut high, Some(&pages()));
    assert!(!diags.iter().any(|d| d.kind == DiagnosticKind::VmDispatcher), "{diags:?}");
    assert_eq!(high.blocks, before.blocks);
}

/// H1c: ни один хендлер не возвращается в диспетчер — `switch` исполняется
/// один раз, машины нет.
#[test]
fn handlers_that_never_return_to_the_dispatcher_are_not_a_vm() {
    let (mut high, id) = vm_high();
    let latch = high.blocks.iter_mut().find(|b| b.id == id[8]).expect("latch");
    let at = 0x194;
    *latch.stmts.last_mut().expect("jump back") = br(id[9], at);
    latch.succs = vec![id[9]];
    for b in &mut high.blocks {
        if b.id == id[1] {
            b.preds.retain(|&p| p != id[8]);
        }
        if b.id == id[9] {
            b.preds.push(id[8]);
        }
    }
    let before = high.clone();
    let diags = apply(&mut high, Some(&pages()));
    assert!(!diags.iter().any(|d| d.kind == DiagnosticKind::VmDispatcher), "{diags:?}");
    assert_eq!(high.blocks, before.blocks);
}
