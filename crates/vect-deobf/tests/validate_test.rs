//! DEOBF-3: сверка переписи CFF перебором всех состояний диспетчера, а не
//! только выборкой входов.
//!
//! Синтетический CFF, исполнимый `eval_high`: `0 → 3 → 2 → 5 → 1 → 4`, руки
//! копят `g = g*2 + (i+1)` в глобальной `*(uint32_t *)0x5000`, рука 4
//! возвращает `g`. Слот состояния — в странице стека оракула, диспетчер —
//! `jmp [TABLE + state*4]`.

use std::sync::Arc;

use smallvec::smallvec;
use vect_analysis::CodeSource;
use vect_analysis::oracle2::{ImageMap, seed_machine};
use vect_decomp::high::{
    AliasClass, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin,
};
use vect_decomp::{Budget, DiagnosticKind, Meter, Profile, eval_high};
use vect_ir::{BlockId, OpCode, RegisterLayout, SsaFunc, Varnode};
use vect_vir_interp::Segment;
use vect_vir_interp::states::{DATA, states};

const STATE: i64 = -20;
/// Слот состояния — в странице стека: её запись не сравнивается.
const SLOT: u64 = DATA + 0x800;
const TABLE: u64 = 0x40_5000;
const G: u64 = 0x5000;
/// Вход, на котором исходный High уходит с найденной цепочки. Ни одно из
/// восьми состояний выборки не несёт его в `ecx`.
const K: u64 = 0x1234_5679;
const ENTRY: u64 = 0x100;
const END: u64 = 0x1c0;

struct Table {
    bytes: Vec<u8>,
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

fn arm_start(state: u64) -> u64 {
    0x130 + state * 0x10
}

fn table() -> Table {
    Table { bytes: (0..6u64).flat_map(|s| (arm_start(s) as u32).to_le_bytes()).collect() }
}

fn image() -> ImageMap {
    ImageMap::from_segments(vec![Segment {
        base: TABLE,
        bytes: Arc::from(table().bytes),
        writable: false,
    }])
}

fn ssa() -> SsaFunc {
    let layout = RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]);
    SsaFunc::new(layout, BlockId::after([]), ENTRY, END)
}

fn c(h: &mut HighFunc, value: u64, size: u16) -> ExprId {
    h.intern(ExprKind::Const { value, size })
}

fn store_state(h: &mut HighFunc, val: ExprId, at: u64) -> Stmt {
    let addr = c(h, SLOT, 8);
    Stmt::Store { addr, val, size: 4, class: AliasClass::Frame { offset: STATE }, addr_insn: at }
}

fn load_g(h: &mut HighFunc) -> ExprId {
    let addr = c(h, G, 8);
    h.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Global { addr: G } })
}

fn br(taken: BlockId, at: u64) -> Stmt {
    Stmt::Branch { cond: None, taken, fall: None, leave: None, addr: at }
}

/// Исполнимый CFF. `leak` — вход сразу после `state = 0` ещё и пишет
/// `state = (x == K) * 3`: запись не константа, и детектор её не видит, так
/// что для него начальное состояние — 0. На `x == K` исходный High идёт
/// `3 → 2 → 5 → 1 → 4` без руки 0, а перепись — всегда с руки 0.
fn flatten(leak: bool) -> HighFunc {
    let mut id = BlockId::after([]);
    let mut ids = Vec::new();
    for _ in 0..10 {
        ids.push(id);
        id = id.next();
    }
    let (entry, header, disp, epi) = (ids[0], ids[1], ids[2], ids[9]);
    let arms: Vec<BlockId> = ids[3..9].to_vec();
    let mut h = HighFunc::empty();
    h.entry = Some(entry);
    let x =
        h.intern_var("a0".to_owned(), TypeHint::Unknown { size: 4 }, VarOrigin::Param { index: 0 });
    let ret = h.intern_var(
        "ret".to_owned(),
        TypeHint::Unknown { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );

    let zero = c(&mut h, 0, 4);
    let mut stmts = vec![store_state(&mut h, zero, ENTRY)];
    if leak {
        let xv = h.intern(ExprKind::Var(x));
        let k = c(&mut h, K, 4);
        let eq = h.intern(ExprKind::Op { code: OpCode::IntEqual, args: smallvec![xv, k], size: 1 });
        let wide = h.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![eq], size: 4 });
        let three = c(&mut h, 3, 4);
        let s =
            h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![wide, three], size: 4 });
        stmts.push(store_state(&mut h, s, ENTRY + 4));
    }
    stmts.push(br(header, ENTRY + 8));
    let block = |id, start, succs, preds, stmts| HighBlock {
        id,
        start,
        end: start + 0x10,
        succs,
        preds,
        stmts,
    };
    h.blocks.push(block(entry, ENTRY, vec![header], vec![], stmts));

    let mut header_preds = vec![entry];
    header_preds.extend(arms.iter().enumerate().filter(|(i, _)| *i != 4).map(|(_, &a)| a));
    h.blocks.push(block(header, 0x110, vec![disp], header_preds, vec![br(disp, 0x118)]));

    // `return *(uint32_t *)(TABLE + zext(state) * 4)` — `jmp [table]`.
    let slot = c(&mut h, SLOT, 8);
    let state = h.intern(ExprKind::Load {
        addr: slot,
        size: 4,
        class: AliasClass::Frame { offset: STATE },
    });
    let wide = h.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![state], size: 8 });
    let four = c(&mut h, 4, 8);
    let scaled =
        h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![wide, four], size: 8 });
    let base = c(&mut h, TABLE, 8);
    let at =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![base, scaled], size: 8 });
    let target =
        h.intern(ExprKind::Load { addr: at, size: 4, class: AliasClass::Global { addr: TABLE } });
    h.blocks.push(block(
        disp,
        0x120,
        arms.clone(),
        vec![header],
        vec![Stmt::JumpInd { target, addr: 0x128 }],
    ));

    let next = [3u64, 4, 5, 2, 0, 1];
    for (i, &arm) in arms.iter().enumerate() {
        let start = arm_start(i as u64);
        if i == 4 {
            let g = load_g(&mut h);
            let stmts = vec![Stmt::Assign { dst: ret, src: g, addr: start }, br(epi, start + 8)];
            h.blocks.push(block(arm, start, vec![epi], vec![disp], stmts));
            continue;
        }
        let g = load_g(&mut h);
        let two = c(&mut h, 2, 4);
        let dbl =
            h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![g, two], size: 4 });
        let k = c(&mut h, i as u64 + 1, 4);
        let val = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![dbl, k], size: 4 });
        let addr = c(&mut h, G, 8);
        let n = c(&mut h, next[i], 4);
        let stmts = vec![
            Stmt::Store {
                addr,
                val,
                size: 4,
                class: AliasClass::Global { addr: G },
                addr_insn: start,
            },
            store_state(&mut h, n, start + 4),
            br(header, start + 8),
        ];
        h.blocks.push(block(arm, start, vec![header], vec![disp], stmts));
    }
    h.blocks.push(block(
        epi,
        0x1b0,
        vec![],
        vec![arms[4]],
        vec![Stmt::Return { val: None, addr: 0x1b0 }],
    ));
    h
}

fn meter() -> Meter {
    Meter::new(Budget::deterministic(Profile::Default))
}

/// `eax` после исполнения `high` на состоянии `i` генератора, с `ecx = x`,
/// если задан.
fn eax(high: &HighFunc, i: usize, x: Option<u64>) -> u64 {
    let mut m = seed_machine(&states()[i], 64, Some(&image()));
    if let Some(x) = x {
        m.write(&Varnode::reg(8, 8), x).unwrap();
    }
    eval_high(&mut m, high, ENTRY, END).expect("eval_high");
    m.read(&Varnode::reg(0, 4)).unwrap()
}

fn flattening(diags: &[vect_decomp::Diagnostic]) -> Vec<String> {
    diags
        .iter()
        .filter(|d| d.kind == DiagnosticKind::Flattening)
        .map(|d| d.message.clone())
        .collect()
}

/// Чистый CFF: перепись сверена исполнением на выборке и из каждого из
/// шести состояний диспетчера — и сообщение говорит ровно это, не
/// «доказано» (RV-H, находка 26).
#[test]
fn a_clean_flattening_is_checked_from_every_dispatcher_state() {
    let mut high = flatten(false);
    let out = vect_deobf::run(&mut high, &ssa(), Some(&table()), 64, &mut meter());
    let msgs = flattening(&out.diagnostics);
    assert!(
        msgs.iter().any(|m| m
            == "flattening recovered (checked by execution on 8 sample inputs and from each of \
                all 6 dispatcher states on 2 inputs)"),
        "{msgs:?}"
    );
    assert!(out.done);
}

/// Рука 0 выпадает только при `x == K`: восемь входов выборки этого не
/// видят (перепись с ними сходится), перебор состояний — видит: навязанное
/// состояние `s` исходный High тут же затирает и уходит в руку 0, а не в
/// руку `s`. Перепись откатывается в «suspected».
#[test]
fn a_divergence_that_eight_samples_miss_is_rejected_by_the_state_sweep() {
    let original = flatten(true);

    // Перепись без сверки (`deobf`) делается — и она неверна на `x == K`.
    let mut rewritten = original.clone();
    let diags = vect_deobf::deobf(&mut rewritten, &ssa(), Some(&table()), &mut meter());
    assert!(
        flattening(&diags)
            .iter()
            .any(|m| m == "flattening recovered (not checked by execution: image bitness unknown)"),
        "{diags:?}"
    );
    assert_ne!(rewritten.blocks, original.blocks);
    assert_ne!(
        eax(&original, 0, Some(K)),
        eax(&rewritten, 0, Some(K)),
        "на x == K исходный и переписанный обязаны разойтись"
    );
    // ...но выборка (восемь состояний, что сверяла прежняя проверка) этого
    // не видит.
    for i in 0..8 {
        assert_eq!(eax(&original, i, None), eax(&rewritten, i, None), "state #{i}");
    }

    // Сверка перебором отвергает перепись.
    let mut high = original.clone();
    let out = vect_deobf::run(&mut high, &ssa(), Some(&table()), 64, &mut meter());
    let msgs = flattening(&out.diagnostics);
    assert!(
        msgs.iter().any(|m| m.contains("suspected")
            && m.contains("disagrees with the original from dispatcher state")),
        "{msgs:?}"
    );
    assert!(!msgs.iter().any(|m| m.contains("recovered")), "{msgs:?}");
    assert!(!out.done);
    assert_eq!(high.blocks, original.blocks, "перепись не откачена");
}
