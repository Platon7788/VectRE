//! Построение SSA по Braun et al. на функциях, собранных `code_asm`.
//!
//! Тест на реальном образе живёт в `vect-cli/tests/ssa_real_image_test.rs` —
//! см. R1 в журнале стадии A3.
use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, LiftedFunc, SsaBuildError, build_ssa, lift_function, recover_cfg};
use vect_disasm::Disassembler;
use vect_ir::{
    Cfg, CfgBuilder, Def, FuncIr, Location, Op, OpCode, Operand, Origin, RegisterLayout, Space,
    SsaFunc, SsaOp, ValueId, Varnode,
};
use vect_lift::x86::X86Lifter;

const ORIGIN: u64 = 0x1_4000_1000;

/// Слоты общих регистров: `n * 8` по раскладке `regfile`.
const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
const RCX: Varnode = Varnode { space: Space::Register, offset: 8, size: 8 };

/// Простейший источник кода: один срез, лежащий по фиксированному адресу.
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

fn layout() -> RegisterLayout {
    X86Lifter::new(64).layout()
}

/// Собрать, восстановить CFG и поднять функцию целиком.
fn lift(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> (LiftedFunc, Cfg) {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    let lifted = lift_function(&code, &dis, &cfg, &X86Lifter::new(64));
    (lifted, cfg)
}

fn build(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> (SsaFunc, Cfg) {
    let (lifted, cfg) = lift(f);
    let ssa = build_ssa(&lifted, &cfg, &layout()).expect("builds");
    ssa.validate().expect("valid SSA");
    (ssa, cfg)
}

/// Определения значений слота `slot` с данным происхождением.
fn defs_of(ssa: &SsaFunc, slot: Varnode, origin: Origin) -> impl Iterator<Item = &Def> {
    ssa.values.iter().filter(move |d| d.location == Location::Slot(slot) && d.origin == origin)
}

#[test]
fn a_straight_line_gets_one_version_per_write_and_no_phis() {
    let (ssa, _) = build(|a| {
        a.mov(rax, 1i64)?;
        a.add(rax, 2i32)?;
        a.ret()
    });
    assert!(ssa.blocks.iter().all(|b| b.phis.is_empty()));
    assert_eq!(defs_of(&ssa, RAX, Origin::Op).count(), 2);
    // Ни одно значение не осталось безымянным куском: записи были полными.
    assert!(ssa.values.iter().all(|d| d.location != Location::Scratch));
}

#[test]
fn a_merge_after_an_if_gets_a_phi_for_the_register_written_on_one_side() {
    let (ssa, cfg) = build(|a| {
        let mut merge = a.create_label();
        a.test(rax, rax)?;
        a.jz(merge)?;
        a.mov(rcx, 1i64)?;
        a.set_label(&mut merge)?;
        a.mov(rax, rcx)?;
        a.ret()
    });
    let (test_block, _) = cfg.blocks().find(|(_, b)| b.start == ORIGIN).unwrap();
    let (mov_block, _) = cfg.blocks().find(|(_, b)| b.succs.len() == 1).unwrap();
    let merge_block = cfg.block(test_block).succs[0];

    let merge = ssa.block(merge_block);
    assert_eq!(merge.phis.len(), 1, "{ssa}");
    let phi = &merge.phis[0];
    assert_eq!(ssa.values[phi.output.index()].location, Location::Slot(RCX));
    assert_eq!(phi.args.len(), 2);
    let arg_from = |b| phi.args.iter().find(|(p, _)| *p == b).map(|(_, v)| ssa.values[v.index()]);
    let from_mov = arg_from(mov_block).expect("аргумент от блока с mov rcx");
    assert_eq!(from_mov.origin, Origin::Op);
    assert_eq!(from_mov.location, Location::Slot(RCX));
    let from_test = arg_from(test_block).expect("аргумент от блока с test");
    assert_eq!(from_test.origin, Origin::Entry);
    assert_eq!(from_test.location, Location::Slot(RCX));
}

#[test]
fn a_loop_header_gets_a_phi_with_a_back_edge_argument() {
    let (ssa, cfg) = build(|a| {
        let mut head = a.create_label();
        a.mov(rcx, 3i64)?;
        a.set_label(&mut head)?;
        a.dec(rcx)?;
        a.jnz(head)?;
        a.ret()
    });
    let (head, _) = cfg.blocks().find(|(id, b)| b.succs.contains(id)).expect("цикл на себя");
    let phis = &ssa.block(head).phis;
    let rcx_phi = phis
        .iter()
        .find(|p| ssa.values[p.output.index()].location == Location::Slot(RCX))
        .unwrap_or_else(|| panic!("нет φ для rcx в заголовке цикла:\n{ssa}"));
    assert_eq!(rcx_phi.args.len(), 2);
    let (_, back) =
        rcx_phi.args.iter().find(|(p, _)| *p == head).expect("аргумент с обратного ребра");
    // Значение с обратного ребра — результат dec в самом заголовке.
    assert_eq!(ssa.values[back.index()].origin, Origin::Op);
    assert!(ssa.block(head).ops.iter().any(|op| op.output == Some(*back)));
}

#[test]
fn a_partial_write_becomes_a_piece_and_a_partial_read_a_subpiece() {
    let (ssa, _) = build(|a| {
        a.mov(al, 1i32)?;
        a.mov(cl, al)?;
        a.ret()
    });
    let ops = || ssa.blocks.iter().flat_map(|b| b.ops.iter());
    // Запись al — новая версия всего слота rax, собранная Piece.
    let piece_into_rax = ops().any(|op| {
        op.code == OpCode::Piece
            && op.output.is_some_and(|o| ssa.values[o.index()].location == Location::Slot(RAX))
    });
    assert!(piece_into_rax, "нет Piece с выходом в слот rax:\n{ssa}");
    // Чтение al — SubPiece от версии rax со смещением 0.
    let subpiece_of_rax = ops().any(|op| {
        op.code == OpCode::SubPiece
            && matches!(op.inputs[0], Operand::Value(v) if ssa.values[v.index()].location == Location::Slot(RAX))
            && op.inputs[1] == Operand::Const { value: 0, size: 1 }
            && op.output.is_some_and(|o| ssa.values[o.index()].size == 1)
    });
    assert!(subpiece_of_rax, "нет SubPiece младшего байта rax:\n{ssa}");
    // Порядок в блоке: SubPiece-чтение куска раньше самой операции, а
    // Piece-сборка новой версии — после неё. `mov cl, al` — единственный
    // Copy, читающий выход SubPiece.
    let ops = &ssa.blocks[0].ops;
    let value_of = |op: &SsaOp| op.output.map(Operand::Value).unwrap();
    let copy_cl = ops
        .iter()
        .position(|op| {
            op.code == OpCode::Copy
                && ops.iter().any(|o| o.code == OpCode::SubPiece && value_of(o) == op.inputs[0])
        })
        .expect("Copy, читающий SubPiece");
    let read = ops
        .iter()
        .position(|op| op.output.is_some() && value_of(op) == ops[copy_cl].inputs[0])
        .unwrap();
    let piece = ops
        .iter()
        .position(|op| op.code == OpCode::Piece && op.inputs[1] == value_of(&ops[copy_cl]))
        .expect("Piece над выходом Copy");
    assert!(read < copy_cl && copy_cl < piece, "порядок {read} < {copy_cl} < {piece}:\n{ssa}");
    // Ни одна версия слота не имеет ширины, отличной от ширины слота.
    for d in &ssa.values {
        if let Location::Slot(s) = d.location {
            assert_eq!(d.size, s.size, "версия слота {s} шириной {}", d.size);
        }
    }
}

#[test]
fn a_register_read_before_any_write_is_an_entry_value() {
    let (ssa, _) = build(|a| {
        a.mov(rcx, rax)?;
        a.ret()
    });
    let rax_defs: Vec<&Def> =
        ssa.values.iter().filter(|d| d.location == Location::Slot(RAX)).collect();
    assert_eq!(rax_defs.len(), 1, "{ssa}");
    assert_eq!(rax_defs[0].origin, Origin::Entry);
}

#[test]
fn trivial_phis_are_removed() {
    // Обе ветви `if` ничего не пишут; чтение rcx на слиянии обязано
    // свернуться в единственное Entry-значение, а не остаться φ(x, x).
    let (ssa, _) = build(|a| {
        let mut merge = a.create_label();
        a.test(rax, rax)?;
        a.jz(merge)?;
        a.jmp(merge)?;
        a.set_label(&mut merge)?;
        a.mov(rax, rcx)?;
        a.ret()
    });
    assert!(ssa.blocks.iter().all(|b| b.phis.is_empty()), "{ssa}");
    let rcx_defs: Vec<&Def> =
        ssa.values.iter().filter(|d| d.location == Location::Slot(RCX)).collect();
    assert_eq!(rcx_defs.len(), 1);
    assert_eq!(rcx_defs[0].origin, Origin::Entry);
    // Удалённая φ не оставила «сироты» — значения без определения.
    assert!(ssa.values.iter().all(|d| d.origin != Origin::Phi));
}

#[test]
fn live_out_candidates_name_the_reaching_value_of_every_register_slot() {
    // rax записан в первом блоке, ret — в последнем: на выходе из последнего
    // блока текущая версия rax — та самая запись, хотя блок её не трогал.
    let (ssa, cfg) = build(|a| {
        let mut done = a.create_label();
        a.mov(rax, 1i64)?;
        a.jmp(done)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let (ret_block, _) = cfg.blocks().find(|(_, b)| b.succs.is_empty()).unwrap();
    let out = &ssa.block(ret_block).live_out_candidates;
    let (_, rax_out) = out.iter().find(|(s, _)| *s == RAX).expect("rax среди кандидатов");
    assert_eq!(ssa.values[rax_out.index()].origin, Origin::Op);
    // Каждый регистровый слот раскладки назван ровно один раз; временных нет.
    for slot in ssa.layout.slots() {
        assert_eq!(out.iter().filter(|(s, _)| s == slot).count(), 1, "слот {slot}");
    }
    assert_eq!(out.len(), ssa.layout.slots().len());
}

#[test]
fn an_incomplete_function_is_refused() {
    let (lifted, cfg) = lift(|a| {
        a.enter(0x10u32, 0u32)?;
        a.ret()
    });
    assert!(!lifted.is_complete());
    assert!(matches!(build_ssa(&lifted, &cfg, &layout()), Err(SsaBuildError::Incomplete)));
}

#[test]
fn a_phi_replaced_by_a_phi_that_the_cascade_then_removes_yields_the_survivor() {
    // Регрессия: `try_remove_trivial_phi` для φ₁ = φ(φ₂, φ₂) возвращала φ₂,
    // хотя каскад по её пользователям уже удалил φ₂ = φ(φ₁, x) → φ(φ₂, x);
    // вызывающий клал мёртвую φ₂ в аргументы следующей φ. Цикл с `if`
    // внутри, где rcx пишется на одной ветви, — минимальная форма, на
    // которой это воспроизводилось.
    let (ssa, cfg) = build(|a| {
        let mut head = a.create_label();
        let mut skip = a.create_label();
        let mut done = a.create_label();
        a.mov(rdx, 5i64)?;
        a.set_label(&mut head)?;
        a.test(rax, rax)?;
        a.jz(skip)?;
        a.mov(rcx, rdx)?;
        a.set_label(&mut skip)?;
        a.dec(rdx)?;
        a.jz(done)?;
        a.jmp(head)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let entry = cfg.entry().unwrap();
    let head = cfg.block(entry).succs[0];
    let (mov_block, _) = cfg.blocks().find(|(_, b)| b.start == cfg.block(head).end).unwrap();
    let skip = cfg.block(mov_block).succs[0];
    let rcx_phi = |b| {
        ssa.block(b)
            .phis
            .iter()
            .find(|p| ssa.values[p.output.index()].location == Location::Slot(RCX))
            .unwrap_or_else(|| {
                panic!(
                    "нет φ для rcx в блоке {}:
{ssa}",
                    b.index()
                )
            })
    };
    // В заголовке rcx — φ(вход: Entry, обратное ребро: φ из skip);
    // в skip — φ(заголовок: φ заголовка, ветвь: mov). Ни одна не свернулась.
    let at_head = rcx_phi(head);
    let at_skip = rcx_phi(skip);
    let arg = |p: &vect_ir::Phi, b| p.args.iter().find(|(x, _)| *x == b).map(|(_, v)| *v).unwrap();
    assert_eq!(ssa.values[arg(at_head, entry).index()].origin, Origin::Entry);
    assert_eq!(
        at_skip.args.iter().find(|(b, _)| *b == head).map(|(_, v)| *v),
        Some(at_head.output)
    );
    assert_eq!(ssa.values[arg(at_skip, mov_block).index()].origin, Origin::Op);
    let (back, _) = cfg.blocks().find(|(id, b)| *id != entry && b.succs.contains(&head)).unwrap();
    assert_eq!(arg(at_head, back), at_skip.output);
}

#[test]
fn an_entry_block_with_a_predecessor_gets_a_synthetic_front_door() {
    // Цикл на точку входа: у входного блока есть предшественник, и φ в нём
    // не могла бы назвать значение слота на входе — ему нет блока. B0,
    // задача 4: перед входом встаёт синтетический блок без операций, и
    // через него φ получает `Entry`-значение.
    let (lifted, cfg) = lift(|a| {
        let mut head = a.create_label();
        a.set_label(&mut head)?;
        a.add(rax, 1i32)?;
        a.cmp(rax, 10i32)?;
        a.jl(head)?;
        a.ret()
    });
    assert!(lifted.is_complete());
    let ssa = build_ssa(&lifted, &cfg, &layout()).expect("строится");
    ssa.validate().expect("valid SSA");

    assert!(ssa.synthetic_entry);
    let real = cfg.entry().unwrap();
    let front = ssa.block(ssa.entry);
    assert_ne!(ssa.entry, real, "вход — синтетический, а не блок CFG");
    assert_eq!(ssa.entry.index(), cfg.len(), "идентификатор — за последним блоком CFG");
    assert!(front.ops.is_empty() && front.phis.is_empty());
    assert_eq!((front.start, front.end), (ORIGIN, ORIGIN));
    assert_eq!(front.succs, vec![real]);
    assert!(front.preds.is_empty());
    assert!(front.live_out_candidates.is_empty(), "на его выходе только Entry-значения");
    // Настоящий вход: синтетический блок первым, обратное ребро — от себя.
    assert_eq!(ssa.block(real).preds, vec![ssa.entry, real]);

    // φ для rax в настоящем входе: Entry через синтетический блок, версия
    // от `add` — по обратному ребру.
    let phi = ssa
        .block(real)
        .phis
        .iter()
        .find(|p| ssa.values[p.output.index()].location == Location::Slot(RAX))
        .unwrap_or_else(|| panic!("нет φ для rax во входном блоке:\n{ssa}"));
    assert_eq!(phi.args.len(), 2);
    let arg = |b| phi.args.iter().find(|(x, _)| *x == b).map(|(_, v)| *v).unwrap();
    assert_eq!(ssa.values[arg(ssa.entry).index()].origin, Origin::Entry);
    let looped = arg(real);
    assert_eq!(ssa.values[looped.index()].origin, Origin::Op);
    assert!(ssa.block(real).ops.iter().any(|op| op.output == Some(looped)), "версия из блока");
    let add = ssa.block(real).ops.iter().find(|op| op.code == OpCode::IntAdd).expect("add");
    assert!(add.inputs.contains(&Operand::Value(phi.output)), "add читает φ:\n{ssa}");

    // Печать: синтетический вход — одной строкой перед блоками, сами блоки
    // нумеруются как в CFG.
    let text = ssa.to_string();
    let first = text.lines().next().unwrap();
    assert_eq!(
        first,
        format!(
            "; block {}: synthetic entry -> block {} @ {ORIGIN:#x}",
            ssa.entry.index(),
            real.index()
        )
    );
    assert!(text.lines().nth(1).unwrap().starts_with(&format!("block {} @ ", real.index())));
    assert!(!text.contains(&format!("block {} @", ssa.entry.index())), "{text}");
}

#[test]
fn a_write_in_the_middle_of_a_slot_keeps_both_edges() {
    // `mov ah, 1` — байт со смещением 1 в восьмибайтовом слоте: остаются
    // младший байт (SubPiece 0, ширина 1) и старшие шесть (SubPiece 2,
    // ширина 6); Piece(x, lo) шириной 2, затем Piece(hi, ·) шириной 8.
    // Старшая часть — всегда первый вход Piece.
    let (ssa, _) = build(|a| {
        a.mov(ah, 1i32)?;
        a.ret()
    });
    let ops = &ssa.blocks[0].ops;
    let size = |v: ValueId| ssa.values[v.index()].size;
    let width = |op: &SsaOp| size(op.output.unwrap());
    let value_of = |op: &SsaOp| op.output.map(Operand::Value).unwrap();
    let subpieces: Vec<&SsaOp> = ops.iter().filter(|op| op.code == OpCode::SubPiece).collect();
    let offsets: Vec<(u64, u16)> = subpieces
        .iter()
        .map(|op| match op.inputs[1] {
            Operand::Const { value, size: 1 } => (value, width(op)),
            other => panic!("смещение SubPiece — байтовая константа, а не {other:?}"),
        })
        .collect();
    assert_eq!(offsets, vec![(0, 1), (2, 6)], "{ssa}");
    let pieces: Vec<&SsaOp> = ops.iter().filter(|op| op.code == OpCode::Piece).collect();
    assert_eq!(pieces.iter().map(|op| width(op)).collect::<Vec<_>>(), vec![2, 8], "{ssa}");
    // Piece шириной 2: старшая часть — записанный байт (выход Copy),
    // младшая — SubPiece 0.
    let copy = ops.iter().find(|op| op.code == OpCode::Copy).unwrap();
    assert_eq!(pieces[0].inputs[0], value_of(copy));
    assert_eq!(pieces[0].inputs[1], value_of(subpieces[0]));
    // Piece шириной 8: старшая часть — SubPiece 2 (шесть байт), младшая —
    // Piece шириной 2; результат — новая версия rax.
    assert_eq!(pieces[1].inputs[0], value_of(subpieces[1]));
    assert_eq!(pieces[1].inputs[1], value_of(pieces[0]));
    assert_eq!(ssa.values[pieces[1].output.unwrap().index()].location, Location::Slot(RAX));
    // Порядок: сама операция раньше всех кусков сборки.
    let copy_at = ops.iter().position(|op| op.code == OpCode::Copy).unwrap();
    assert!(ops.iter().position(|op| op.code == OpCode::SubPiece).unwrap() > copy_at);
}

#[test]
fn a_temp_read_before_its_write_is_an_error_not_the_previous_instructions_value() {
    // Вручную: две «инструкции» в одном блоке. Первая пишет t0, вторая
    // читает t0 раньше записи — лифтер так не делает, но если бы сделал,
    // построитель обязан отказать, а не подсунуть t0 первой инструкции.
    let t0 = Varnode::temp(0, 8);
    let mut ir = FuncIr::new();
    ir.push(ORIGIN, Op::with_output(OpCode::Copy, t0, &[Varnode::constant(1, 8)]));
    ir.push(ORIGIN, Op::with_output(OpCode::Copy, RAX, &[t0]));
    ir.push(ORIGIN + 1, Op::with_output(OpCode::Copy, RCX, &[t0]));
    ir.push(ORIGIN + 1, Op::new(OpCode::Return, &[Varnode::constant(0, 8)]));
    let mut cfg = CfgBuilder::new(ORIGIN);
    let block = cfg.add_block(ORIGIN, ORIGIN + 2);
    let cfg = cfg.build();
    ir.add_block(block, ORIGIN, ORIGIN + 2, 0..4);
    let lifted = LiftedFunc { ir, refused: Vec::new(), entry: ORIGIN, end: ORIGIN + 2, bits: 64 };
    assert_eq!(
        build_ssa(&lifted, &cfg, &layout()).err(),
        Some(SsaBuildError::TempReadBeforeWrite(t0))
    );
}
