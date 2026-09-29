//! Unflatten: `state = const` arms stitch to a line; missing next keeps dispatcher.

use rustc_hash::FxHashSet;
use smallvec::smallvec;
use vect_analysis::CodeSource;
use vect_decomp::high::{
    AliasClass, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin,
};
use vect_decomp::{Budget, DiagnosticKind, Meter, Profile};
use vect_ir::{BlockId, OpCode, RegisterLayout, SsaFunc, Varnode};

const STATE: i64 = -20;
/// Таблица переходов диспетчера: `jmp [TABLE + (state - bias)*4]`.
const TABLE: u64 = 0x40_5000;

/// Образ с таблицей: запись `i` — начало руки состояния `i + bias`.
struct Table {
    bytes: Vec<u8>,
}

impl Table {
    fn new(starts: &[u64]) -> Self {
        Table { bytes: starts.iter().flat_map(|s| (*s as u32).to_le_bytes()).collect() }
    }
}

impl CodeSource for Table {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(TABLE)?).ok()?;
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

/// `Load(TABLE + (state - bias)*4)` — выборка записи по слоту состояния.
fn dispatch_val(h: &mut HighFunc, bias: u64) -> ExprId {
    let slot_addr = h.intern(ExprKind::Const { value: 0, size: 8 });
    let state = h.intern(ExprKind::Load {
        addr: slot_addr,
        size: 4,
        class: AliasClass::Frame { offset: STATE },
    });
    let idx = if bias == 0 {
        state
    } else {
        let b = h.intern(ExprKind::Const { value: bias, size: 4 });
        h.intern(ExprKind::Op { code: OpCode::IntSub, args: smallvec![state, b], size: 4 })
    };
    let wide = h.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![idx], size: 8 });
    let four = h.intern(ExprKind::Const { value: 4, size: 8 });
    let scaled =
        h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![wide, four], size: 8 });
    let base = h.intern(ExprKind::Const { value: TABLE, size: 8 });
    let addr =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![base, scaled], size: 8 });
    h.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Global { addr: TABLE } })
}

fn dummy_ssa() -> SsaFunc {
    let layout = RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]);
    SsaFunc::new(layout, BlockId::after([]), 0, 1)
}

fn budget() -> Budget {
    Budget::deterministic(Profile::Default)
}

fn apply(high: &mut HighFunc) -> Vec<vect_decomp::Diagnostic> {
    apply_with(high, None)
}

fn apply_with(high: &mut HighFunc, code: Option<&dyn CodeSource>) -> Vec<vect_decomp::Diagnostic> {
    let ssa = dummy_ssa();
    let mut meter = Meter::new(budget());
    vect_deobf::deobf(high, &ssa, code, &mut meter)
}

/// Начала рук по состоянию: состояние `i` — рука `id[3 + i]` (0x130 + i·0x10).
fn case_starts() -> Vec<u64> {
    (0..6u64).map(|i| 0x130 + i * 0x10).collect()
}

fn recovered(diags: &[vect_decomp::Diagnostic]) -> bool {
    diags.iter().any(|d| d.kind == DiagnosticKind::Flattening && d.message.contains("recovered"))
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

fn store_state(h: &mut HighFunc, val: u64, at: u64) -> Stmt {
    let c = h.intern(ExprKind::Const { value: val, size: 4 });
    let ea = h.intern(ExprKind::Const { value: 0, size: 8 });
    Stmt::Store {
        addr: ea,
        val: c,
        size: 4,
        class: AliasClass::Frame { offset: STATE },
        addr_insn: at,
    }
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

/// 0→3→2→5→1→4 like `trap_flatten`; диспетчер — `jmp [TABLE + state*4]`.
fn flatten_high(case0_writes_next: bool) -> (HighFunc, Vec<BlockId>) {
    flatten_high_biased(case0_writes_next, 0)
}

/// То же, но состояния сдвинуты на `bias`, а диспетчер вычитает его:
/// `jmp [TABLE + (state - bias)*4]`.
fn flatten_high_biased(case0_writes_next: bool, bias: u64) -> (HighFunc, Vec<BlockId>) {
    let id = ids(12);
    let mut h = HighFunc::empty();
    h.entry = Some(id[0]);
    let dummy_addr = h.intern(ExprKind::Const { value: 0, size: 8 });
    let dummy = h.intern(ExprKind::Load {
        addr: dummy_addr,
        size: 4,
        class: AliasClass::Frame { offset: STATE },
    });
    let entry_st = vec![store_state(&mut h, bias, 0x100), br(id[1], 0x108)];
    push(&mut h, id[0], 0x100, vec![id[1]], vec![], entry_st);
    let hdr = vec![Stmt::Branch {
        cond: Some(dummy),
        taken: id[9],
        fall: Some(id[2]),
        leave: None,
        addr: 0x11c,
    }];
    push(&mut h, id[1], 0x110, vec![id[9], id[2]], vec![id[0], id[10]], hdr);
    let val = dispatch_val(&mut h, bias);
    let disp_ret = Stmt::JumpInd { target: val, addr: 0x128 };
    push(&mut h, id[2], 0x120, id[3..9].to_vec(), vec![id[1]], vec![disp_ret]);
    let nexts = [3u64, 4, 5, 2, 0, 1].map(|n| n + bias);
    for (i, &nxt) in nexts.iter().enumerate() {
        let b = id[3 + i];
        let start = 0x130 + (i as u64) * 0x10;
        let (succs, preds, stmts) = if i == 4 {
            (vec![id[11]], vec![id[2]], vec![br(id[11], start + 8)])
        } else {
            let mut stmts = Vec::new();
            if !(i == 0 && !case0_writes_next) {
                stmts.push(store_state(&mut h, nxt, start));
            }
            stmts.push(br(id[10], start + 8));
            (vec![id[10]], vec![id[2]], stmts)
        };
        push(&mut h, b, start, succs, preds, stmts);
    }
    push(&mut h, id[9], 0x190, vec![id[11]], vec![id[1]], vec![br(id[11], 0x198)]);
    push(
        &mut h,
        id[10],
        0x1a0,
        vec![id[1]],
        vec![id[3], id[4], id[5], id[6], id[8]],
        vec![br(id[1], 0x1a4)],
    );
    let ep = ret(&mut h, 0x1b8);
    push(&mut h, id[11], 0x1b0, vec![], vec![id[7], id[9]], vec![ep]);
    (h, id)
}

fn line(high: &HighFunc) -> Vec<BlockId> {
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
fn trap_flatten_shape_stitches_0_3_2_5_1_4() {
    let (mut high, id) = flatten_high(true);
    let table = Table::new(&case_starts());
    let diags = apply_with(&mut high, Some(&table));
    assert!(recovered(&diags), "diags={diags:?}");
    let got = line(&high);
    let want = vec![id[0], id[3], id[6], id[5], id[8], id[4], id[7], id[11]];
    assert_eq!(got, want, "stitched {:?}", got);
    let disp = high.blocks.iter().find(|b| b.id == id[2]).expect("disp");
    assert!(disp.succs.is_empty() && disp.stmts.is_empty(), "dispatcher still live");
}

#[test]
fn recovered_flatten_drops_unreachable_dispatcher_vars() {
    let (mut high, _) = flatten_high(true);
    high.intern_var("junk".to_owned(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
    let table = Table::new(&case_starts());
    apply_with(&mut high, Some(&table));
    assert!(
        high.vars.iter().all(|v| v.name != "junk"),
        "junk survived DCE: {:?}",
        high.vars.iter().map(|v| &v.name).collect::<Vec<_>>()
    );
}

#[test]
fn missing_state_transition_keeps_dispatcher() {
    let (mut high, id) = flatten_high(false);
    let table = Table::new(&case_starts());
    let diags = apply_with(&mut high, Some(&table));
    assert!(
        !diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::Flattening && d.message.contains("recovered")),
        "claimed recovered: {diags:?}"
    );
    let disp = high.blocks.iter().find(|b| b.id == id[2]).expect("disp");
    assert_eq!(disp.succs.len(), 6, "dispatcher succs {:?}", disp.succs);
}

#[test]
fn return_without_state_machine_is_untouched() {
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
    let diags = apply(&mut high);
    assert!(!diags.iter().any(|d| d.kind == DiagnosticKind::Flattening), "{diags:?}");
    assert_eq!(high.blocks[0].stmts.len(), 1);
}

/// DEOBF-3: без таблицы переходов соответствие «состояние → рука» не
/// доказано — CFG не переписывается (раньше руки раздавались по порядку
/// адресов), подозрение названо диагностикой.
#[test]
fn without_a_jump_table_the_dispatcher_is_only_suspected() {
    let (mut high, id) = flatten_high(true);
    let before = high.clone();
    let diags = apply(&mut high);
    assert!(!recovered(&diags), "claimed recovered without a table: {diags:?}");
    assert!(
        diags
            .iter()
            .any(|d| d.kind == DiagnosticKind::Flattening && d.message.contains("suspected")),
        "{diags:?}"
    );
    assert_eq!(high.blocks, before.blocks, "CFG rewritten without proof");
    let disp = high.blocks.iter().find(|b| b.id == id[2]).expect("disp");
    assert_eq!(disp.succs.len(), 6);
}

/// DEOBF-3: диспетчер `switch (state - 1)`: запись таблицы `i` — состояние
/// `i + 1`. Раньше смещение терялось, и руки сшивались со сдвигом на одну.
#[test]
fn a_biased_state_index_maps_states_through_the_bias() {
    let (mut high, id) = flatten_high_biased(true, 1);
    let table = Table::new(&case_starts());
    let diags = apply_with(&mut high, Some(&table));
    assert!(recovered(&diags), "diags={diags:?}");
    let want = vec![id[0], id[3], id[6], id[5], id[8], id[4], id[7], id[11]];
    assert_eq!(line(&high), want);
}

/// DEOBF-3: таблица, чья запись ведёт не в руку диспетчера (чужие данные), —
/// не доказательство.
#[test]
fn a_table_pointing_outside_the_cases_is_not_proof() {
    let (mut high, _) = flatten_high(true);
    let mut starts = case_starts();
    starts[2] = 0x9999;
    let table = Table::new(&starts);
    let diags = apply_with(&mut high, Some(&table));
    assert!(!recovered(&diags), "{diags:?}");
}

/// DEOBF-4: рука, что кончается условным переходом (не безусловным путём
/// назад к диспетчеру), не переписывается в `goto` — иначе потерялась бы
/// ветка.
#[test]
fn a_case_arm_with_a_conditional_exit_is_not_rewritten() {
    let (mut high, id) = flatten_high(true);
    // Рука состояния 3 (id[6]) теперь ветвится: `if (c) goto exit`.
    let c = high.intern_var(
        "c".to_owned(),
        TypeHint::Unknown { size: 1 },
        VarOrigin::Param { index: 0 },
    );
    let cond = high.intern(ExprKind::Var(c));
    let arm = high.blocks.iter_mut().find(|b| b.id == id[6]).expect("arm");
    let last = arm.stmts.len() - 1;
    arm.stmts[last] = Stmt::Branch {
        cond: Some(cond),
        taken: id[11],
        fall: Some(id[10]),
        leave: None,
        addr: 0x168,
    };
    arm.succs = vec![id[11], id[10]];
    let before = high.clone();
    let table = Table::new(&case_starts());
    let diags = apply_with(&mut high, Some(&table));
    assert!(!recovered(&diags), "{diags:?}");
    assert_eq!(high.blocks, before.blocks, "conditional arm rewritten");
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

/// RV-H (4): таблица переходов диспетчера в записываемой памяти — не
/// доказательство: CFG не трогается, подозрение названо.
#[test]
fn a_dispatcher_table_in_writable_memory_is_not_proof() {
    let (mut high, _) = flatten_high(true);
    let before = high.clone();
    let table = Table::new(&case_starts());
    let diags = apply_with(&mut high, Some(&Writable(&table)));
    assert!(!recovered(&diags), "{diags:?}");
    assert!(
        diags.iter().any(|d| d.kind == DiagnosticKind::Flattening
            && d.message.contains("suspected")
            && d.message.contains("writable memory")),
        "{diags:?}"
    );
    assert_eq!(high.blocks, before.blocks);
}

/// RV-H (9): бюджет, кончившийся на любом шаге (в том числе сразу после
/// переписи), оставляет High исходным или переписанным целиком.
#[test]
fn an_exhausted_budget_never_leaves_a_half_done_rewrite() {
    let (original, _) = flatten_high(true);
    let table = Table::new(&case_starts());
    let ssa = dummy_ssa();
    let full = budget();
    for ops in 0..400u64 {
        let mut high = original.clone();
        let mut meter = Meter::new(Budget { ops, ..full });
        let diags = vect_deobf::deobf(&mut high, &ssa, Some(&table), &mut meter);
        if !recovered(&diags) {
            assert_eq!(high, original, "ops={ops}: {diags:?}");
        }
    }
}
