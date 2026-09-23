//! ANA-4: построение SSA не рекурсивно по глубине CFG.
//!
//! Чтение слота, не тронутого с входа, идёт через предшественников назад до
//! самого входа; у рекурсивного Braun et al. это глубина стека, равная длине
//! цепочки блоков. Сто тысяч блоков на потоке с маленьким стеком — переполнение
//! стека (аварийное завершение процесса, не паника). Здесь CFG собирается
//! вручную: цепочка «ромбов», чтобы через рекурсию шли и одиночные
//! предшественники, и φ со многими предшественниками, и каскад удаления
//! тривиальных φ.

use vect_analysis::{LiftedFunc, build_ssa};
use vect_ir::{CfgBuilder, FuncIr, Op, OpCode, Origin, Space, Varnode};
use vect_lift::x86::X86Lifter;

const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
const RCX: Varnode = Varnode { space: Space::Register, offset: 8, size: 8 };

/// `n` ромбов: `A_i → B_i, C_i → A_{i+1}`; в последнем блоке `rcx = rax + 1`.
/// Ни один блок до последнего `rax` не пишет — чтение идёт до входа.
fn diamond_chain(n: usize) -> (LiftedFunc, vect_ir::Cfg) {
    const BASE: u64 = 0x1000;
    let mut cb = CfgBuilder::new(BASE);
    let mut ir = FuncIr::new();
    let mut ids = Vec::new();
    let mut addr = BASE;
    for _ in 0..n {
        for _ in 0..3 {
            ids.push((cb.add_block(addr, addr + 1), addr));
            addr += 1;
        }
    }
    let last = cb.add_block(addr, addr + 1);
    for i in 0..n {
        let (a, _) = ids[3 * i];
        let (b, _) = ids[3 * i + 1];
        let (c, _) = ids[3 * i + 2];
        cb.add_edge(a, b);
        cb.add_edge(a, c);
        let next = if i + 1 < n { ids[3 * i + 3].0 } else { last };
        cb.add_edge(b, next);
        cb.add_edge(c, next);
    }
    let cfg = cb.build();
    for &(id, at) in &ids {
        let first = ir.len();
        ir.add_block(id, at, at + 1, first..first);
        ir.blocks_mut().last_mut().unwrap().succs = cfg.block(id).succs.iter().copied().collect();
    }
    let first = ir.len();
    ir.push(addr, Op::with_output(OpCode::IntAdd, RCX, &[RAX, Varnode::constant(1, 8)]));
    ir.add_block(last, addr, addr + 1, first..ir.len());
    let lifted = LiftedFunc { ir, refused: Vec::new(), entry: BASE, end: addr + 1, bits: 64 };
    (lifted, cfg)
}

#[test]
fn a_thirty_thousand_block_chain_builds_on_a_small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let (lifted, cfg) = diamond_chain(10_000);
            let layout = X86Lifter::new(64).layout();
            let ssa = build_ssa(&lifted, &cfg, &layout).expect("builds");
            // Все φ по `rax` тривиальны (оба аргумента — одно значение с
            // входа) и удалены: `rax` в последнем блоке — `Entry`.
            let rax_phis = ssa
                .blocks
                .iter()
                .flat_map(|b| &b.phis)
                .filter(|p| ssa.values[p.output.index()].location == vect_ir::Location::Slot(RAX))
                .count();
            assert_eq!(rax_phis, 0);
            let add = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::IntAdd);
            let add = add.expect("the add survives");
            let vect_ir::Operand::Value(v) = add.inputs[0] else { panic!("rax is a value") };
            assert_eq!(ssa.values[v.index()].origin, Origin::Entry);
        })
        .expect("spawn");
    handle.join().expect("no panic, no stack overflow");
}

/// Детерминированный xorshift: без новых зависимостей.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Собрать `LiftedFunc` по готовому CFG: в блоке `i` — операции `ops[i]`
/// (`out = a + 1`), блок `i` лежит по адресу `BASE + i`.
fn func_of(cfg: &vect_ir::Cfg, ops: &[Vec<(Varnode, Varnode)>]) -> LiftedFunc {
    const BASE: u64 = 0x1000;
    let mut ir = FuncIr::new();
    for (id, b) in cfg.blocks() {
        let first = ir.len();
        for &(out, a) in &ops[id.index()] {
            ir.push(b.start, Op::with_output(OpCode::IntAdd, out, &[a, Varnode::constant(1, 8)]));
        }
        ir.add_block(id, b.start, b.end, first..ir.len());
        ir.blocks_mut().last_mut().unwrap().succs = b.succs.iter().copied().collect();
    }
    LiftedFunc { ir, refused: Vec::new(), entry: BASE, end: BASE + cfg.len() as u64, bits: 64 }
}

/// Случайный CFG, как его отдаёт `recover_cfg`: каждый блок достижим от
/// входа (блок 0) — остовное дерево рёбер `j → i` при `j < i`, — плюс 0–2
/// случайных ребра из каждого блока (обратные рёбра, петли на себя, рёбра во
/// вход). В каждом блоке 0–2 операции, читающие и пишущие `rax`/`rcx`.
fn random_func(rng: &mut Rng, n: usize) -> (LiftedFunc, vect_ir::Cfg) {
    const BASE: u64 = 0x1000;
    let regs = [RAX, RCX];
    let mut cb = CfgBuilder::new(BASE);
    let ids: Vec<_> = (0..n).map(|i| cb.add_block(BASE + i as u64, BASE + i as u64 + 1)).collect();
    for i in 1..n {
        cb.add_edge(ids[rng.below(i)], ids[i]);
    }
    for &id in &ids {
        for _ in 0..rng.below(3) {
            cb.add_edge(id, ids[rng.below(n)]);
        }
    }
    let cfg = cb.build();
    let ops: Vec<Vec<(Varnode, Varnode)>> = (0..n)
        .map(|_| (0..rng.below(3)).map(|_| (regs[rng.below(2)], regs[rng.below(2)])).collect())
        .collect();
    (func_of(&cfg, &ops), cfg)
}

/// ANA-6: каскад удаления тривиальных φ мог удалить φ, в которую ещё
/// дописывались аргументы, — `expect("φ ещё в блоке")` паниковал. Тысячи
/// случайных CFG с циклами: построение не паникует и даёт корректный SSA.
#[test]
fn random_cfgs_with_loops_build_valid_ssa_without_panicking() {
    let layout = X86Lifter::new(64).layout();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..3000 {
        let n = 2 + rng.below(12);
        let (lifted, cfg) = random_func(&mut rng, n);
        let ssa =
            build_ssa(&lifted, &cfg, &layout).unwrap_or_else(|e| panic!("round {round}: {e}"));
        assert_eq!(ssa.validate(), Ok(()), "round {round}");
    }
}

/// Цикл из блоков с одним предшественником, недостижимый от входа: чтение
/// слота в нём ходило по кругу без конца (у рекурсии — переполнение стека).
/// Теперь это значение слота на входе.
#[test]
fn an_unreachable_cycle_of_single_predecessor_blocks_reads_the_entry_value() {
    let mut cb = CfgBuilder::new(0x1000);
    let _entry = cb.add_block(0x1000, 0x1001);
    let x = cb.add_block(0x1001, 0x1002);
    let y = cb.add_block(0x1002, 0x1003);
    cb.add_edge(x, y);
    cb.add_edge(y, x);
    let cfg = cb.build();
    let lifted = func_of(&cfg, &[vec![], vec![], vec![(RCX, RAX)]]);
    let ssa = build_ssa(&lifted, &cfg, &X86Lifter::new(64).layout()).expect("builds");
    assert_eq!(ssa.validate(), Ok(()));
    let add = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::IntAdd).unwrap();
    let vect_ir::Operand::Value(v) = add.inputs[0] else { panic!("rax is a value") };
    assert_eq!(ssa.values[v.index()].origin, Origin::Entry);
}

/// Цикл, где тело лежит по адресу раньше заголовка (MSVC: `jmp` на условие
/// внизу): `E → H`, `H → b`, `b → H`, `H → X`. `rax` пишет только `E`.
/// Чтение `rax` в `b` (при сборе `live_out_candidates`) идёт `b → H`, а из
/// `H` — назад в `b`: цепочка упирается в φ заголовка, и она тривиальна —
/// в цикле `rax` не меняется. Ранняя версия развёрнутой рекурсии принимала
/// повторный вход в `b` за цикл без определений и подставляла значение на
/// входе функции — φ(v, entry) вместо v (расхождения ssa-census на lua).
#[test]
fn a_loop_body_placed_before_its_header_keeps_the_value_from_before_the_loop() {
    let mut cb = CfgBuilder::new(0x1000);
    let e = cb.add_block(0x1000, 0x1001);
    let b = cb.add_block(0x1001, 0x1002);
    let h = cb.add_block(0x1002, 0x1003);
    let x = cb.add_block(0x1003, 0x1004);
    cb.add_edge(e, h);
    cb.add_edge(h, b);
    cb.add_edge(h, x);
    cb.add_edge(b, h);
    let cfg = cb.build();
    let lifted = func_of(&cfg, &[vec![(RAX, RCX)], vec![], vec![], vec![]]);
    let ssa = build_ssa(&lifted, &cfg, &X86Lifter::new(64).layout()).expect("builds");
    assert_eq!(ssa.validate(), Ok(()));
    let rax_phis = ssa
        .blocks
        .iter()
        .flat_map(|blk| &blk.phis)
        .filter(|p| ssa.values[p.output.index()].location == vect_ir::Location::Slot(RAX))
        .count();
    assert_eq!(rax_phis, 0, "rax is not changed in the loop");
    for blk in &ssa.blocks {
        if let Some(&(_, v)) = blk.live_out_candidates.iter().find(|(s, _)| *s == RAX) {
            assert_eq!(ssa.values[v.index()].origin, Origin::Op, "block {:?}", blk.id);
        }
    }
}
