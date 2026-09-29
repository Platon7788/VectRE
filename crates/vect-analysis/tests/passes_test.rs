//! Проходы над SSA — протяжка копий, свёртка условий, DCE — и метрики
//! флагов: что именно остаётся в функции после прохода. Согласие с Low проверяет оракул 2
//! (`oracle2_test.rs`); здесь — структура.

use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::*;
use vect_analysis::{
    CodeSource, LiftedFunc, build_ssa, eliminate_dead, flag_metrics, fold_conditions,
    lift_function, propagate_copies, recover_cfg, run_passes,
};
use vect_disasm::Disassembler;
use vect_ir::{Location, OpCode, Operand, Origin, Space, SsaFunc, SsaOp, Varnode};
use vect_lift::x86::{X86Lifter, regfile};

const ORIGIN: u64 = 0x1_4000_1000;

const RAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 8 };
const RCX: Varnode = Varnode { space: Space::Register, offset: 8, size: 8 };
const RDX: Varnode = Varnode { space: Space::Register, offset: 16, size: 8 };
const RBX: Varnode = Varnode { space: Space::Register, offset: 24, size: 8 };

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

/// Собрать, поднять, построить SSA — до проходов.
fn build(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> (LiftedFunc, SsaFunc) {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    build_code(a.assemble(ORIGIN).expect("encodes"), None)
}

/// То же, но функция кончается на метке, которую вернул `f`: байты за ней
/// есть, но функции не принадлежат — как граница из `.pdata`.
fn build_bounded(
    f: impl FnOnce(&mut CodeAssembler) -> Result<CodeLabel, IcedError>,
) -> (LiftedFunc, SsaFunc) {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let end = f(&mut a).expect("assembles");
    let result = a
        .assemble_options(ORIGIN, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .expect("encodes");
    let limit = result.label_ip(&end).expect("метка конца поставлена");
    build_code(result.inner.code_buffer, Some(limit))
}

fn build_code(bytes: Vec<u8>, limit: Option<u64>) -> (LiftedFunc, SsaFunc) {
    let code = Slice { base: ORIGIN, bytes };
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, limit);
    let lifter = X86Lifter::new(64);
    let lifted = lift_function(&code, &dis, &cfg, &lifter);
    let ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds");
    ssa.validate().expect("valid SSA");
    (lifted, ssa)
}

/// Все операции функции, по блокам.
fn ops(ssa: &SsaFunc) -> impl Iterator<Item = &SsaOp> {
    ssa.blocks.iter().flat_map(|b| b.ops.iter())
}

fn count(ssa: &SsaFunc, code: OpCode) -> usize {
    ops(ssa).filter(|op| op.code == code).count()
}

/// Операции, чей выход — версия слота `slot`.
fn defs_of(ssa: &SsaFunc, slot: Varnode) -> Vec<&SsaOp> {
    ops(ssa)
        .filter(|op| {
            op.output.is_some_and(|o| ssa.values[o.index()].location == Location::Slot(slot))
        })
        .collect()
}

/// Сколько операций пишут в какой-нибудь флаг.
fn flag_defs(ssa: &SsaFunc) -> usize {
    regfile::FLAG_BITS.iter().map(|(f, _)| defs_of(ssa, *f).len()).sum()
}

/// Значение слота на выходе блока по `live_out_candidates`.
fn live_out(ssa: &SsaFunc, block: usize, slot: Varnode) -> Option<vect_ir::ValueId> {
    ssa.blocks[block].live_out_candidates.iter().find(|(s, _)| *s == slot).map(|(_, v)| *v)
}

// ── Протяжка копий ───────────────────────────────────────────────────────

#[test]
fn after_copy_propagation_nobody_reads_the_copy_but_the_copy_itself_stays() {
    let (_, mut ssa) = build(|a| {
        a.mov(rax, rcx)?;
        a.add(rdx, rax)?;
        a.ret()
    });
    let copy = defs_of(&ssa, RAX)[0].clone();
    assert_eq!(copy.code, OpCode::Copy);
    let rax1 = copy.output.unwrap();
    let rcx0 = match copy.inputs[0] {
        Operand::Value(v) => v,
        _ => panic!("копия из константы"),
    };
    // До прохода rax#1 читают `add` и его флаги.
    assert!(ssa.uses_of(rax1) >= 1, "{ssa}");

    propagate_copies(&mut ssa);
    ssa.validate().expect("valid after copies");
    assert_eq!(ssa.uses_of(rax1), 0, "{ssa}");
    assert!(ops(&ssa).any(|op| *op == copy), "сама копия остаётся до DCE:\n{ssa}");
    // Сложение читает теперь rcx#0 — а не rax#1.
    let add = ops(&ssa).find(|op| op.code == OpCode::IntAdd && op.addr != ORIGIN).unwrap();
    assert_eq!(add.inputs[1], Operand::Value(rcx0), "{ssa}");
    // А живое-на-выходе для rax — по-прежнему rax#1: это версия слота rax,
    // и её определение — та самая запись регистра, которую DCE обязан
    // сохранить (исполнитель пишет регистры сквозь по определениям).
    assert_eq!(live_out(&ssa, 0, RAX), Some(rax1));
}

#[test]
fn a_register_written_by_a_copy_keeps_the_copy_when_it_is_live_at_exit() {
    let (_, mut ssa) = build(|a| {
        a.mov(rax, rcx)?;
        a.mov(rdx, 1i64)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    // rax#1 = Copy rcx#0 — жив на `ret`, остаётся; rdx#1 = 1 перекрыт
    // rdx#2 = 2 до выхода — удалён.
    assert_eq!(defs_of(&ssa, RAX).len(), 1, "{ssa}");
    assert_eq!(defs_of(&ssa, RAX)[0].code, OpCode::Copy);
    let rdx_defs = defs_of(&ssa, RDX);
    assert_eq!(rdx_defs.len(), 1, "{ssa}");
    assert_eq!(rdx_defs[0].inputs[0], Operand::Const { value: 2, size: 8 }, "{ssa}");
}

#[test]
fn copy_chains_resolve_to_the_root() {
    let (_, mut ssa) = build(|a| {
        a.mov(rax, rcx)?;
        a.mov(rdx, rax)?;
        a.mov(rbx, rdx)?;
        a.ret()
    });
    let rcx0 = ssa
        .values
        .iter()
        .position(|d| d.location == Location::Slot(RCX) && d.origin == Origin::Entry)
        .expect("rcx на входе");
    propagate_copies(&mut ssa);
    ssa.validate().expect("valid after copies");
    let rbx_copy = defs_of(&ssa, RBX)[0];
    assert_eq!(rbx_copy.code, OpCode::Copy);
    match rbx_copy.inputs[0] {
        Operand::Value(v) => assert_eq!(v.index(), rcx0, "{ssa}"),
        _ => panic!("копия из константы"),
    }
    // Версия rbx на выходе — по-прежнему выход самой копии.
    assert_eq!(live_out(&ssa, 0, RBX), rbx_copy.output);
}

// ── DCE ──────────────────────────────────────────────────────────────────

#[test]
fn a_compare_before_ret_loses_all_six_flags_and_the_subtraction() {
    let (_, mut ssa) = build(|a| {
        a.cmp(rax, rcx)?;
        a.ret()
    });
    assert_eq!(flag_defs(&ssa), 6, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntSub), 1);

    eliminate_dead(&mut ssa);
    ssa.validate().expect("valid after DCE");
    assert_eq!(flag_defs(&ssa), 0, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntSub), 0, "{ssa}");
    assert_no_orphans(&ssa);
}

/// Ни одного значения-сироты: всё, что осталось, либо с эффектом, либо
/// читается, либо живёт на выходе.
fn assert_no_orphans(ssa: &SsaFunc) {
    for op in ops(ssa) {
        let Some(out) = op.output else { continue };
        let live_at_exit =
            ssa.blocks.iter().any(|b| b.live_out_candidates.iter().any(|(_, v)| *v == out));
        assert!(
            op.code == OpCode::Load || ssa.uses_of(out) > 0 || live_at_exit,
            "лишняя операция {op:?}:\n{ssa}"
        );
    }
}

/// Значения, от которых `v` зависит транзитивно — через входы определяющей
/// операции и аргументы φ, — вместе с самим `v`.
fn depends_on(ssa: &SsaFunc, v: vect_ir::ValueId) -> Vec<vect_ir::ValueId> {
    let mut seen = vec![v];
    let mut work = vec![v];
    while let Some(cur) = work.pop() {
        let mut inputs: Vec<vect_ir::ValueId> = Vec::new();
        for b in &ssa.blocks {
            for p in b.phis.iter().filter(|p| p.output == cur) {
                inputs.extend(p.args.iter().map(|&(_, a)| a));
            }
            for op in b.ops.iter().filter(|op| op.output == Some(cur)) {
                inputs.extend(op.inputs.iter().filter_map(|i| match i {
                    Operand::Value(x) => Some(*x),
                    Operand::Const { .. } => None,
                }));
            }
        }
        for i in inputs {
            if !seen.contains(&i) {
                seen.push(i);
                work.push(i);
            }
        }
    }
    seen
}

#[test]
fn a_compare_before_jl_keeps_sf_of_and_the_subtraction_only() {
    let (_, mut ssa) = build(|a| {
        let mut less = a.create_label();
        a.cmp(rax, rcx)?;
        a.jl(less)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut less)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    eliminate_dead(&mut ssa);
    ssa.validate().expect("valid after DCE");
    assert_eq!(defs_of(&ssa, regfile::SF).len(), 1, "{ssa}");
    assert_eq!(defs_of(&ssa, regfile::OF).len(), 1, "{ssa}");
    for dead in [regfile::CF, regfile::ZF, regfile::PF, regfile::AF] {
        assert!(defs_of(&ssa, dead).is_empty(), "{dead} должен быть удалён:\n{ssa}");
    }
    assert_eq!(count(&ssa, OpCode::IntSub), 1, "{ssa}");
    assert_eq!(count(&ssa, OpCode::CBranch), 1);
    // Ровно то, что нужно `jl`: ни `IntLess` (CF), ни `IntEqual` (ZF, PF),
    // ни цепочки чётности — и ничего осиротевшего.
    for gone in [OpCode::IntLess, OpCode::IntEqual, OpCode::IntRight, OpCode::IntXor] {
        assert_eq!(count(&ssa, gone), 0, "{gone:?} лишний:\n{ssa}");
    }
    assert_no_orphans(&ssa);
    // Предикат перехода транзитивно читает SF и OF.
    let cbranch = ops(&ssa).find(|op| op.code == OpCode::CBranch).unwrap();
    let Operand::Value(pred) = cbranch.inputs[1] else {
        panic!("предикат — константа")
    };
    let deps = depends_on(&ssa, pred);
    for flag in [regfile::SF, regfile::OF] {
        assert!(
            deps.iter().any(|v| ssa.values[v.index()].location == Location::Slot(flag)),
            "предикат не читает {flag}:\n{ssa}"
        );
    }
}

#[test]
fn the_carry_of_an_add_survives_when_adc_reads_it() {
    let (_, mut ssa) = build(|a| {
        a.add(rax, rcx)?;
        a.adc(rdx, rbx)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let cf = defs_of(&ssa, regfile::CF);
    assert_eq!(cf.len(), 1, "остаётся только CF от add:\n{ssa}");
    assert_eq!(cf[0].code, OpCode::IntCarry, "{ssa}");
    assert_eq!(cf[0].addr, ORIGIN, "CF — от первой инструкции");
    // Остальные флаги обеих инструкций мертвы.
    for dead in [regfile::ZF, regfile::SF, regfile::PF, regfile::AF, regfile::OF] {
        assert!(defs_of(&ssa, dead).is_empty(), "{dead} должен быть удалён:\n{ssa}");
    }
}

#[test]
fn the_load_of_a_cmov_stays_even_though_the_condition_may_be_false() {
    let (_, mut ssa) = build(|a| {
        a.test(rax, rax)?;
        a.cmovz(rax, qword_ptr(rsp + 8))?;
        a.ret()
    });
    // `ret` тоже читает память: два Load до и два после.
    assert_eq!(count(&ssa, OpCode::Load), 2, "{ssa}");
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(count(&ssa, OpCode::Load), 2, "{ssa}");
    // ZF жив: его читает выбор; остальные флаги `test` мертвы.
    assert_eq!(defs_of(&ssa, regfile::ZF).len(), 1, "{ssa}");
    for dead in [regfile::CF, regfile::SF, regfile::PF, regfile::AF, regfile::OF] {
        assert!(defs_of(&ssa, dead).is_empty(), "{dead} должен быть удалён:\n{ssa}");
    }
}

#[test]
fn pushfq_after_a_compare_keeps_four_flags_and_reads_the_two_twins() {
    let (_, mut ssa) = build(|a| {
        a.cmp(rax, rcx)?;
        a.pushfq()?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    // Четыре флага — как определения; ZF и CF слово флагов читает в виде
    // `a == b` и `a < b` (свёртка условий), и сами определения мертвы.
    for flag in [regfile::PF, regfile::AF, regfile::SF, regfile::OF] {
        assert_eq!(defs_of(&ssa, flag).len(), 1, "{flag} обязан выжить:\n{ssa}");
    }
    for flag in [regfile::ZF, regfile::CF] {
        assert!(defs_of(&ssa, flag).is_empty(), "{flag} читается как формула:\n{ssa}");
    }
    assert_eq!(count(&ssa, OpCode::Store), 1);
    let store = ops(&ssa).find(|op| op.code == OpCode::Store).unwrap();
    let Operand::Value(word) = store.inputs[1] else { panic!("{ssa}") };
    let deps = depends_on(&ssa, word);
    for code in [OpCode::IntEqual, OpCode::IntLess] {
        assert!(
            deps.iter().any(|v| ssa.values[v.index()].location == Location::Scratch
                && def_of(&ssa, *v).code == code),
            "слово флагов не читает {code:?} по операндам:\n{ssa}"
        );
    }
}

#[test]
fn a_partial_write_keeps_its_piece_because_the_register_is_live_at_exit() {
    let (_, mut ssa) = build(|a| {
        a.mov(al, 1u32)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(count(&ssa, OpCode::Piece), 1, "{ssa}");
    assert_eq!(count(&ssa, OpCode::SubPiece), 1, "верхние семь байт rax#0:\n{ssa}");
    let rax1 = defs_of(&ssa, RAX);
    assert_eq!(rax1.len(), 1);
    assert_eq!(rax1[0].code, OpCode::Piece);
    assert_eq!(live_out(&ssa, 0, RAX), rax1[0].output);
}

#[test]
fn temporaries_without_readers_are_removed_but_the_register_they_feed_is_kept() {
    let (_, mut ssa) = build(|a| {
        // `xor` пишет rax (жив на выходе) и шесть флагов через цепочку
        // временных чётности; флаги и их временные — мертвы.
        a.xor(rax, rcx)?;
        a.ret()
    });
    let before = ssa.values.len();
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(count(&ssa, OpCode::IntXor), 1, "{ssa}");
    assert_eq!(flag_defs(&ssa), 0, "{ssa}");
    // Всякая оставшаяся временная кем-то читается: цепочка чётности ушла
    // целиком, а адрес возврата у `ret` читает `Return`.
    for (i, d) in ssa.values.iter().enumerate() {
        if d.location == Location::Scratch {
            let v = ops(&ssa).find_map(|op| op.output.filter(|o| o.index() == i)).unwrap();
            assert!(ssa.uses_of(v) > 0, "временная #{i} без читателей:\n{ssa}");
        }
    }
    assert_eq!(count(&ssa, OpCode::IntRight), 0, "цепочка чётности:\n{ssa}");
    assert!(ssa.values.len() < before, "значения перенумерованы: {before} → {}", ssa.values.len());
}

#[test]
fn a_call_inside_a_block_keeps_the_registers_reaching_it_not_only_the_blocks_end() {
    let (_, mut ssa) = build(|a| {
        a.xor(rcx, rcx)?;
        a.mov(rax, 0x9000i64)?;
        a.call(rax)?;
        a.mov(rcx, 7i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    // rcx#1 = 0 видит вызываемый, rcx#2 = 7 — вызывающий: живы оба.
    // Корень «в конце блока» один этого не даёт: там только rcx#2.
    let rcx_defs = defs_of(&ssa, RCX);
    assert_eq!(rcx_defs.len(), 2, "{ssa}");
    assert_eq!(count(&ssa, OpCode::CallInd), 1, "{ssa}");
    // Флаги `xor` вызываемому по ABI не нужны — и временные его цепочки
    // чётности тоже: временная сама себе слот, но не регистр.
    assert_eq!(flag_defs(&ssa), 0, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntRight), 0, "{ssa}");
}

#[test]
fn a_function_ending_in_a_conditional_jump_is_an_exit_on_its_fall_through() {
    // Граница функции — сразу за `jl`: невзятая дорога уходит наружу, и в
    // CFG у блока один преемник — взятая цель. `rcx = 5` видит тот, кто
    // получит управление за границей, — определение обязано выжить.
    let (_, mut ssa) = build_bounded(|a| {
        let mut head = a.create_label();
        let mut end = a.create_label();
        a.and(rax, 63i32)?;
        a.and(rbx, 63i32)?;
        a.set_label(&mut head)?;
        a.inc(rax)?;
        a.mov(rcx, 5i64)?;
        a.cmp(rax, rbx)?;
        a.jl(head)?;
        a.set_label(&mut end)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        Ok(end)
    });
    let jl_block = ssa.blocks.iter().find(|b| b.ops.iter().any(|op| op.code == OpCode::CBranch));
    let jl_block = jl_block.expect("блок с jl");
    assert_eq!(jl_block.succs.len(), 1, "проваливание наружу дуги не даёт:\n{ssa}");
    assert!(ssa.blocks.iter().all(|b| b.start != jl_block.end), "за jl блока нет:\n{ssa}");

    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let rcx_defs = defs_of(&ssa, RCX);
    assert_eq!(rcx_defs.len(), 1, "{ssa}");
    assert_eq!(rcx_defs[0].inputs[0], Operand::Const { value: 5, size: 8 }, "{ssa}");
}

#[test]
fn a_call_in_a_merge_block_keeps_the_register_of_every_predecessor() {
    // rdx = 1 на одной дороге, rdx = 2 на другой; в блоке слияния первое
    // обращение к rdx — запись *после* вызова, так что φ для rdx нет
    // (Braun заводит её только на чтение), и вызов видит версию того
    // предшественника, откуда пришли. Живы обе — и запись после вызова.
    let (_, mut ssa) = build(|a| {
        let mut less = a.create_label();
        let mut merge = a.create_label();
        a.cmp(rax, rcx)?;
        a.jl(less)?;
        a.mov(rdx, 1i64)?;
        a.jmp(merge)?;
        a.set_label(&mut less)?;
        a.mov(rdx, 2i64)?;
        a.set_label(&mut merge)?;
        a.mov(rbx, 0x9000i64)?;
        a.call(rbx)?;
        a.mov(rdx, 3i64)?;
        a.ret()
    });
    let merge = ssa.blocks.iter().find(|b| b.preds.len() == 2).expect("блок слияния");
    assert!(
        merge.phis.iter().all(|p| ssa.values[p.output.index()].location != Location::Slot(RDX)),
        "φ для rdx нет — посылка теста:
{ssa}"
    );

    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let mut consts: Vec<u64> = defs_of(&ssa, RDX)
        .iter()
        .filter_map(|op| match op.inputs[0] {
            Operand::Const { value, .. } => Some(value),
            _ => None,
        })
        .collect();
    consts.sort_unstable();
    assert_eq!(consts, [1, 2, 3], "{ssa}");
}

#[test]
fn a_rep_at_the_function_bound_keeps_the_register_its_exit_sees() {
    // Виток `rep` начинается с проверки счётчика и `CBranch` на следующую
    // инструкцию — в голове блока, а не в конце. Граница функции стоит
    // сразу за `rep`, лидера для следующей инструкции нет, единственный
    // преемник блока — он сам, и уход наружу виден только по самой
    // операции.
    let (_, mut ssa) = build_bounded(|a| {
        let mut end = a.create_label();
        a.and(rcx, 63i32)?;
        a.lea(rdi, ptr(rsp - 0x100))?;
        a.mov(rdx, 7i64)?;
        a.rep().stosb()?;
        a.set_label(&mut end)?;
        a.ret()?;
        Ok(end)
    });
    let rep = ssa
        .blocks
        .iter()
        .find(|b| {
            b.ops
                .iter()
                .position(|op| op.code == OpCode::CBranch)
                .is_some_and(|i| i + 1 < b.ops.len())
        })
        .expect("блок витка: CBranch не последней операцией");
    assert_eq!(
        rep.succs,
        [rep.id],
        "виток — сам себе единственный преемник:
{ssa}"
    );

    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let rdx_defs = defs_of(&ssa, RDX);
    assert_eq!(rdx_defs.len(), 1, "{ssa}");
    assert_eq!(rdx_defs[0].inputs[0], Operand::Const { value: 7, size: 8 }, "{ssa}");
}

#[test]
fn a_loop_keeps_its_phi_and_counter_but_loses_the_flags_of_the_body() {
    let (_, mut ssa) = build(|a| {
        let mut head = a.create_label();
        a.and(rcx, 63i32)?;
        a.inc(rcx)?;
        a.set_label(&mut head)?;
        a.add(rax, rcx)?;
        a.loop_(head)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let phis: usize = ssa.blocks.iter().map(|b| b.phis.len()).sum();
    assert_eq!(phis, 2, "rax и rcx сливаются в заголовке:\n{ssa}");
    assert_eq!(flag_defs(&ssa), 0, "`loop` флагов не читает, `ret` их не отдаёт:\n{ssa}");
}

// ── Метрики ──────────────────────────────────────────────────────────────

#[test]
fn flag_metrics_of_a_compare_before_ret_are_six_zero_zero() {
    let (lifted, mut ssa) = build(|a| {
        a.cmp(rax, rcx)?;
        a.ret()
    });
    let before = flag_metrics(&lifted.ir, &ssa);
    assert_eq!((before.low_flag_ops, before.ssa_flag_ops), (6, 6));
    run_passes(&mut ssa);
    let m = flag_metrics(&lifted.ir, &ssa);
    assert_eq!(m.low_flag_ops, 6);
    assert_eq!(m.ssa_flag_ops, 0, "{ssa}");
    assert_eq!(m.ssa_flag_reads, 0, "{ssa}");
}

#[test]
fn flag_metrics_of_a_compare_before_js_count_the_flag_read() {
    // `js` — чтение SF по праву (свёртка его не трогает): после проходов
    // остаётся одна флаговая операция и одно чтение.
    let (lifted, mut ssa) = build(|a| {
        let mut neg = a.create_label();
        a.cmp(rax, rcx)?;
        a.js(neg)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut neg)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    let m = flag_metrics(&lifted.ir, &ssa);
    assert_eq!(m.low_flag_ops, 6);
    assert_eq!(m.ssa_flag_ops, 1, "только SF:\n{ssa}");
    assert_eq!(m.ssa_flag_reads, 1, "{ssa}");
}

// ── Свёртка условий ──────────────────────────────────────────────────────

/// Операция, определяющая `v`.
fn def_of(ssa: &SsaFunc, v: vect_ir::ValueId) -> &SsaOp {
    ops(ssa)
        .find(|op| op.output == Some(v))
        .unwrap_or_else(|| panic!("#{} без операции", v.index()))
}

/// Номер `Entry`-значения слота.
fn entry_index(ssa: &SsaFunc, slot: Varnode) -> usize {
    ssa.values
        .iter()
        .position(|d| d.location == Location::Slot(slot) && d.origin == Origin::Entry)
        .unwrap_or_else(|| panic!("{slot} на входе"))
}

/// Предикат единственного `CBranch` функции.
fn branch_predicate(ssa: &SsaFunc) -> vect_ir::ValueId {
    let cbranch = ops(ssa).find(|op| op.code == OpCode::CBranch).expect("есть CBranch");
    match cbranch.inputs[1] {
        Operand::Value(v) => v,
        Operand::Const { .. } => panic!("предикат — константа:\n{ssa}"),
    }
}

type Jcc = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;
type Body = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// `cmp rax, rcx; jcc less; mov rdx, 1; ret; less: mov rdx, 2; ret`.
fn cmp_then(jcc: Jcc) -> (LiftedFunc, SsaFunc) {
    build(|a| {
        let mut less = a.create_label();
        a.cmp(rax, rcx)?;
        jcc(a, less)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut less)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    })
}

/// Что должно стоять на месте предиката после `cmp a, b`: сравнение
/// операндов — в порядке `(a, b)` или `(b, a)` — либо `BoolNot` над ним.
#[derive(Clone, Copy)]
enum Shape {
    Cmp(OpCode, bool),
    NotCmp(OpCode, bool),
}

fn assert_shape(ssa: &SsaFunc, v: vect_ir::ValueId, shape: Shape, what: &str) {
    let (code, swapped, op) = match shape {
        Shape::Cmp(code, swapped) => (code, swapped, def_of(ssa, v)),
        Shape::NotCmp(code, swapped) => {
            let not = def_of(ssa, v);
            assert_eq!(not.code, OpCode::BoolNot, "{what}:\n{ssa}");
            let Operand::Value(inner) = not.inputs[0] else {
                panic!("{what}: BoolNot константы")
            };
            (code, swapped, def_of(ssa, inner))
        }
    };
    assert_eq!(op.code, code, "{what}:\n{ssa}");
    let (a, b) = (entry_index(ssa, RAX), entry_index(ssa, RCX));
    let (x, y) = if swapped { (b, a) } else { (a, b) };
    let ids: Vec<usize> = op
        .inputs
        .iter()
        .map(|i| match i {
            Operand::Value(v) => v.index(),
            Operand::Const { .. } => panic!("{what}: константа на месте операнда:\n{ssa}"),
        })
        .collect();
    assert_eq!(ids, [x, y], "{what}: операнды не те или не в том порядке:\n{ssa}");
}

#[test]
fn every_arithmetic_jcc_after_cmp_becomes_one_comparison_of_the_operands() {
    use Shape::*;
    let table: [(&str, Jcc, Shape); 10] = [
        ("jl", |a, l| a.jl(l), Cmp(OpCode::IntSLess, false)),
        ("jge", |a, l| a.jge(l), Cmp(OpCode::IntSLessEqual, true)),
        ("jle", |a, l| a.jle(l), Cmp(OpCode::IntSLessEqual, false)),
        ("jg", |a, l| a.jg(l), Cmp(OpCode::IntSLess, true)),
        ("jb", |a, l| a.jb(l), Cmp(OpCode::IntLess, false)),
        ("jae", |a, l| a.jae(l), NotCmp(OpCode::IntLess, false)),
        ("jbe", |a, l| a.jbe(l), Cmp(OpCode::IntLessEqual, false)),
        ("ja", |a, l| a.ja(l), Cmp(OpCode::IntLess, true)),
        ("je", |a, l| a.je(l), Cmp(OpCode::IntEqual, false)),
        ("jne", |a, l| a.jne(l), Cmp(OpCode::IntNotEqual, false)),
    ];
    for (name, jcc, shape) in table {
        let (lifted, mut ssa) = cmp_then(jcc);
        run_passes(&mut ssa);
        ssa.validate().expect("valid after passes");
        assert_shape(&ssa, branch_predicate(&ssa), shape, name);
        let m = flag_metrics(&lifted.ir, &ssa);
        assert_eq!(m.ssa_flag_reads, 0, "{name}: флаги всё ещё читаются:\n{ssa}");
        assert_eq!(m.ssa_flag_ops, 0, "{name}: флаги всё ещё пишутся:\n{ssa}");
        assert_no_orphans(&ssa);
    }
}

#[test]
fn sign_overflow_and_parity_jumps_keep_reading_their_flag() {
    // Граница стадии, а не дефект: `js`/`jo`/`jp` читают один флаг, у
    // которого нет более короткой записи через операнды `cmp`.
    let table: [(&str, Jcc, Varnode); 6] = [
        ("js", |a, l| a.js(l), regfile::SF),
        ("jns", |a, l| a.jns(l), regfile::SF),
        ("jo", |a, l| a.jo(l), regfile::OF),
        ("jno", |a, l| a.jno(l), regfile::OF),
        ("jp", |a, l| a.jp(l), regfile::PF),
        ("jnp", |a, l| a.jnp(l), regfile::PF),
    ];
    for (name, jcc, flag) in table {
        let (lifted, mut ssa) = cmp_then(jcc);
        run_passes(&mut ssa);
        ssa.validate().expect("valid after passes");
        let m = flag_metrics(&lifted.ir, &ssa);
        assert_eq!(m.ssa_flag_reads, 1, "{name}:\n{ssa}");
        assert_eq!(defs_of(&ssa, flag).len(), 1, "{name}: {flag} обязан остаться:\n{ssa}");
        let deps = depends_on(&ssa, branch_predicate(&ssa));
        assert!(
            deps.iter().any(|v| ssa.values[v.index()].location == Location::Slot(flag)),
            "{name}: предикат не читает {flag}:\n{ssa}"
        );
    }
}

#[test]
fn jz_after_test_reads_the_zero_flag_which_is_already_the_and_against_zero() {
    // `ZF = IntEqual(IntAnd(a, b), 0)` короче не пишется, и свёртка его не
    // трогает: предикат — сам ZF, и это одно чтение флага по праву — как у
    // `js`. Двойник-копия той же формулы лишь подправил бы метрику.
    let (lifted, mut ssa) = build(|a| {
        let mut zero = a.create_label();
        a.test(rax, rax)?;
        a.jz(zero)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut zero)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let zf = branch_predicate(&ssa);
    assert_eq!(ssa.values[zf.index()].location, Location::Slot(regfile::ZF), "{ssa}");
    let pred = def_of(&ssa, zf);
    assert_eq!(pred.code, OpCode::IntEqual, "{ssa}");
    let Operand::Value(t) = pred.inputs[0] else { panic!("{ssa}") };
    assert_eq!(def_of(&ssa, t).code, OpCode::IntAnd, "{ssa}");
    assert_eq!(pred.inputs[1], Operand::Const { value: 0, size: 8 }, "{ssa}");
    let m = flag_metrics(&lifted.ir, &ssa);
    assert_eq!(m.ssa_flag_reads, 1, "{ssa}");
    assert_eq!(m.ssa_flag_ops, 1, "{ssa}");
    assert_no_orphans(&ssa);
}

#[test]
fn setl_and_cmovl_after_cmp_fold_like_jl() {
    let builds: [(&str, Body); 2] = [
        ("setl", |a| {
            a.cmp(rax, rcx)?;
            a.setl(dl)?;
            a.ret()
        }),
        ("cmovl", |a| {
            a.cmp(rax, rcx)?;
            a.cmovl(rdx, rbx)?;
            a.ret()
        }),
    ];
    for (name, code) in builds {
        let (lifted, mut ssa) = build(code);
        run_passes(&mut ssa);
        ssa.validate().expect("valid after passes");
        let less: Vec<&SsaOp> = ops(&ssa).filter(|op| op.code == OpCode::IntSLess).collect();
        assert_eq!(less.len(), 1, "{name}:\n{ssa}");
        assert_shape(&ssa, less[0].output.unwrap(), Shape::Cmp(OpCode::IntSLess, false), name);
        assert_eq!(count(&ssa, OpCode::IntNotEqual), 0, "{name}: SF != OF остался:\n{ssa}");
        let m = flag_metrics(&lifted.ir, &ssa);
        assert_eq!(m.ssa_flag_reads, 0, "{name}:\n{ssa}");
        assert_eq!(m.ssa_flag_ops, 0, "{name}:\n{ssa}");
    }
}

#[test]
fn sf_of_a_cmp_and_of_of_a_rol_are_not_one_comparison() {
    // `rol` пишет OF (и CF), но не SF: у `jl` SF — от `cmp`, OF — от
    // `rol`. Это не «rax < rcx», и свёртка обязана пройти мимо.
    let (lifted, mut ssa) = build(|a| {
        let mut less = a.create_label();
        a.cmp(rax, rcx)?;
        a.rol(rdx, 1u32)?;
        a.jl(less)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut less)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(count(&ssa, OpCode::IntSLess), 1, "только SF = t < 0:\n{ssa}");
    assert_eq!(def_of(&ssa, branch_predicate(&ssa)).code, OpCode::IntNotEqual, "{ssa}");
    assert_eq!(defs_of(&ssa, regfile::SF).len(), 1, "{ssa}");
    assert!(!defs_of(&ssa, regfile::OF).is_empty(), "{ssa}");
    assert!(flag_metrics(&lifted.ir, &ssa).ssa_flag_reads >= 1, "{ssa}");
}

#[test]
fn a_cmp_followed_by_add_and_jl_folds_nothing() {
    // SF и OF у `jl` — оба от `add` (t = IntAdd): не `cmp`-цепочка.
    let (lifted, mut ssa) = build(|a| {
        let mut less = a.create_label();
        a.cmp(rax, rcx)?;
        a.add(rdx, 1i32)?;
        a.jl(less)?;
        a.mov(rdx, 1i64)?;
        a.ret()?;
        a.set_label(&mut less)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    assert_eq!(def_of(&ssa, branch_predicate(&ssa)).code, OpCode::IntNotEqual, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntSub), 0, "`cmp` целиком мёртв:\n{ssa}");
    assert_eq!(defs_of(&ssa, regfile::SF).len(), 1, "{ssa}");
    assert_eq!(defs_of(&ssa, regfile::OF).len(), 1, "{ssa}");
    assert!(flag_metrics(&lifted.ir, &ssa).ssa_flag_reads >= 1, "{ssa}");
}

/// `cmp rax, rcx` и все шестнадцать `jcc` подряд, каждый — в свой выход.
fn cmp_then_sixteen_jumps() -> (LiftedFunc, SsaFunc) {
    build(|a| {
        let jumps: [Jcc; 16] = [
            |a, l| a.jl(l),
            |a, l| a.jge(l),
            |a, l| a.jle(l),
            |a, l| a.jg(l),
            |a, l| a.jb(l),
            |a, l| a.jae(l),
            |a, l| a.jbe(l),
            |a, l| a.ja(l),
            |a, l| a.je(l),
            |a, l| a.jne(l),
            |a, l| a.js(l),
            |a, l| a.jns(l),
            |a, l| a.jo(l),
            |a, l| a.jno(l),
            |a, l| a.jp(l),
            |a, l| a.jnp(l),
        ];
        let mut labels: Vec<CodeLabel> = (0..16).map(|_| a.create_label()).collect();
        a.cmp(rax, rcx)?;
        for (jcc, l) in jumps.iter().zip(&labels) {
            jcc(a, *l)?;
        }
        a.ret()?;
        for (i, l) in labels.iter_mut().enumerate() {
            a.set_label(l)?;
            a.mov(rdx, i as i64 + 1)?;
            a.ret()?;
        }
        Ok(())
    })
}

#[test]
fn fold_conditions_is_at_its_fixed_point_after_one_call() {
    let (lifted, mut ssa) = cmp_then_sixteen_jumps();
    propagate_copies(&mut ssa);
    fold_conditions(&mut ssa);
    ssa.validate().expect("valid after fold");
    let once = ssa.to_string();
    fold_conditions(&mut ssa);
    assert_eq!(ssa.to_string(), once, "второй вызов что-то изменил");

    eliminate_dead(&mut ssa);
    ssa.validate().expect("valid after DCE");
    // jl, jg — IntSLess (третий — сам SF ради js); jge, jle —
    // IntSLessEqual; jbe — IntLessEqual; jb и ja — IntLess; je — IntEqual;
    // jne — IntNotEqual. Шесть флаговых переходов — шесть чтений: SF, OF, PF.
    assert_eq!(count(&ssa, OpCode::IntSLess), 3, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntSLessEqual), 2, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntLessEqual), 1, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntLess), 2, "{ssa}");
    assert_eq!(count(&ssa, OpCode::IntNotEqual), 1, "{ssa}");
    let m = flag_metrics(&lifted.ir, &ssa);
    assert_eq!(m.ssa_flag_reads, 6, "{ssa}");
    assert_eq!(m.ssa_flag_ops, 3, "SF, OF, PF:\n{ssa}");
    for dead in [regfile::CF, regfile::ZF, regfile::AF] {
        assert!(defs_of(&ssa, dead).is_empty(), "{dead} должен быть удалён:\n{ssa}");
    }
    assert_no_orphans(&ssa);
}

#[test]
fn je_and_pushf_read_the_same_equality_and_the_zero_flag_itself_dies() {
    // Один двойник `a == b` на всех читателей ZF — и переход, и слово
    // флагов; само определение ZF остаётся без читателей и уходит.
    let (lifted, mut ssa) = build(|a| {
        let mut eq = a.create_label();
        a.cmp(rax, rcx)?;
        a.je(eq)?;
        a.pushfq()?;
        a.ret()?;
        a.set_label(&mut eq)?;
        a.mov(rdx, 2i64)?;
        a.ret()
    });
    run_passes(&mut ssa);
    ssa.validate().expect("valid after passes");
    let eq = branch_predicate(&ssa);
    assert_shape(&ssa, eq, Shape::Cmp(OpCode::IntEqual, false), "je");
    assert_eq!(count(&ssa, OpCode::IntEqual), 2, "`a == b` и PF:\n{ssa}");
    let store = ops(&ssa).find(|op| op.code == OpCode::Store).unwrap();
    let Operand::Value(word) = store.inputs[1] else { panic!("{ssa}") };
    assert!(depends_on(&ssa, word).contains(&eq), "слово флагов читает не тот `a == b`:\n{ssa}");
    assert!(defs_of(&ssa, regfile::ZF).is_empty(), "{ssa}");
    let m = flag_metrics(&lifted.ir, &ssa);
    assert_eq!(m.ssa_flag_ops, 4, "PF, AF, SF, OF ради pushfq:\n{ssa}");
}

#[test]
fn a_compare_of_a_narrow_register_folds_across_its_separate_subpiece_reads() {
    // `eax` — кусок `rax`, и построитель заводит по `SubPiece(rax, 0)` на
    // каждое чтение: у `IntSub` и у `IntLess` одного `cmp` операнды —
    // разные значения с одной формулой. Свёртка обязана их узнать.
    let table: [(&str, Body, OpCode); 3] = [
        (
            "cmp eax, 8; jb",
            |a| {
                let mut l = a.create_label();
                a.cmp(eax, 8i32)?;
                a.jb(l)?;
                a.ret()?;
                a.set_label(&mut l)?;
                a.ret()
            },
            OpCode::IntLess,
        ),
        (
            "cmp ax, cx; jbe",
            |a| {
                let mut l = a.create_label();
                a.cmp(ax, cx)?;
                a.jbe(l)?;
                a.ret()?;
                a.set_label(&mut l)?;
                a.ret()
            },
            OpCode::IntLessEqual,
        ),
        (
            "cmp al, 3; ja",
            |a| {
                let mut l = a.create_label();
                a.cmp(al, 3i32)?;
                a.ja(l)?;
                a.ret()?;
                a.set_label(&mut l)?;
                a.ret()
            },
            OpCode::IntLess,
        ),
    ];
    for (name, body, code) in table {
        let (lifted, mut ssa) = build(body);
        run_passes(&mut ssa);
        ssa.validate().expect("valid after passes");
        let pred = def_of(&ssa, branch_predicate(&ssa));
        assert_eq!(
            pred.code, code,
            "{name}:
{ssa}"
        );
        let m = flag_metrics(&lifted.ir, &ssa);
        assert_eq!(
            m.ssa_flag_reads, 0,
            "{name}:
{ssa}"
        );
        assert_eq!(
            m.ssa_flag_ops, 0,
            "{name}:
{ssa}"
        );
        assert_no_orphans(&ssa);
    }
}
