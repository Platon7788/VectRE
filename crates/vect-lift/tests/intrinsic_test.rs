//! Интринсики проверяются структурно, а не оракулом: у узла нет семантики,
//! которую можно было бы сравнить с эмулятором. Что здесь проверяется —
//! честность формы: какие варноды узел читает, какие пишет, в каком порядке
//! раздаёт несколько приёмников и как называет себя обратно.

use iced_x86::code_asm::*;
use vect_ir::{FuncIr, IntrinsicId, Op, OpCode, Space, Varnode};
use vect_lift::x86::{X86Lifter, regfile};

fn lift(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> FuncIr {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    f(&mut a).expect("assembles");
    let bytes = a.assemble(0x1000).expect("encodes");
    let mut ir = FuncIr::new();
    X86Lifter::new(bits).lift_bytes(&bytes, 0x1000, &mut ir).expect("lifts");
    ir
}

fn the_intrinsic(ir: &FuncIr) -> &Op {
    let mut found = ir.ops().map(|(_, op)| op).filter(|op| matches!(op.code, OpCode::Intrinsic(_)));
    let op = found.next().expect("есть интринсик");
    assert!(found.next().is_none(), "интринсик обязан быть один на инструкцию");
    op
}

/// Куда в итоге попал кусок результата интринсика со смещения `off`:
/// `SubPiece` с этой константой, затем единственная запись куска.
fn piece_lands_in(ir: &FuncIr, result: Varnode, off: u64) -> Option<(OpCode, Varnode)> {
    let piece = ir
        .ops()
        .map(|(_, op)| op)
        .find(|op| {
            op.code == OpCode::SubPiece
                && op.inputs[0] == result
                && op.inputs[1] == Varnode::constant(off, 1)
        })?
        .output?;
    ir.ops()
        .map(|(_, op)| op)
        .find(|op| op.inputs.len() == 1 && op.inputs[0] == piece)
        .map(|op| (op.code, op.output.expect("запись куска имеет выход")))
}

const EAX: Varnode = Varnode { space: Space::Register, offset: 0, size: 4 };
const ECX: Varnode = Varnode { space: Space::Register, offset: 8, size: 4 };
const EDX: Varnode = Varnode { space: Space::Register, offset: 16, size: 4 };
const EBX: Varnode = Varnode { space: Space::Register, offset: 24, size: 4 };

#[test]
fn cpuid_names_its_inputs_and_writes_all_four_outputs_in_order() {
    let ir = lift(64, |a| a.cpuid());
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs.as_slice(), &[EAX, ECX]);
    let result = op.output.expect("cpuid что-то пишет");
    assert_eq!(result.size, 16);

    // Порядок кусков — контракт IR: eax, ebx, ecx, edx с шагом в четыре
    // байта. В 64-битном режиме каждый 32-битный приёмник расширяется
    // нулями до полного регистра — то же правило, что у `mov eax, ...`.
    for (off, dst) in [(0u64, EAX), (4, EBX), (8, ECX), (12, EDX)] {
        let full = Varnode::reg(dst.offset, 8);
        assert_eq!(piece_lands_in(&ir, result, off), Some((OpCode::IntZExt, full)), "{dst}");
    }
}

#[test]
fn cpuid_in_32_bit_mode_writes_the_four_registers_as_they_are() {
    let ir = lift(32, |a| a.cpuid());
    let result = the_intrinsic(&ir).output.expect("cpuid что-то пишет");
    for (off, dst) in [(0u64, EAX), (4, EBX), (8, ECX), (12, EDX)] {
        assert_eq!(piece_lands_in(&ir, result, off), Some((OpCode::Copy, dst)), "{dst}");
    }
}

#[test]
fn the_timestamp_family_and_xgetbv_write_edx_before_eax() {
    for bits in [64u32, 32] {
        let ir = lift(bits, |a| a.rdtsc());
        let op = the_intrinsic(&ir);
        assert!(op.inputs.is_empty(), "rdtsc ничего не читает");
        let result = op.output.expect("rdtsc пишет");
        assert_eq!(result.size, 8);
        assert_eq!(piece_lands_in(&ir, result, 0).map(|(_, v)| v.offset), Some(EDX.offset));
        assert_eq!(piece_lands_in(&ir, result, 4).map(|(_, v)| v.offset), Some(EAX.offset));

        let ir = lift(bits, |a| a.rdtscp());
        let result = the_intrinsic(&ir).output.expect("rdtscp пишет");
        assert_eq!(result.size, 12);
        assert_eq!(piece_lands_in(&ir, result, 8).map(|(_, v)| v.offset), Some(ECX.offset));

        let ir = lift(bits, |a| a.xgetbv());
        let op = the_intrinsic(&ir);
        assert_eq!(op.inputs.as_slice(), &[ECX]);
        let result = op.output.expect("xgetbv пишет");
        assert_eq!(result.size, 8);
        assert_eq!(piece_lands_in(&ir, result, 0).map(|(_, v)| v.offset), Some(EDX.offset));
        assert_eq!(piece_lands_in(&ir, result, 4).map(|(_, v)| v.offset), Some(EAX.offset));
    }
}

#[test]
fn a_scalar_double_add_touches_only_the_low_lane() {
    let ir = lift(64, |a| a.addsd(xmm0, xmm1));
    let op = the_intrinsic(&ir);
    let x0 = regfile::xmm(0);
    let x1 = regfile::xmm(1);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x0.offset, 8), Varnode::reg(x1.offset, 8)]);
    let result = op.output.expect("addsd пишет");
    assert_eq!(result.size, 8);
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, Varnode::reg(x0.offset, 8))));
    assert!(!ir.ops().any(|(_, o)| o.output == Some(x0)), "весь xmm0 не переписывается");
}

#[test]
fn a_scalar_single_op_uses_a_four_byte_lane() {
    let ir = lift(32, |a| a.mulss(xmm2, xmm3));
    let op = the_intrinsic(&ir);
    let x2 = regfile::xmm(2);
    let x3 = regfile::xmm(3);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x2.offset, 4), Varnode::reg(x3.offset, 4)]);
    let result = op.output.expect("mulss пишет");
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, Varnode::reg(x2.offset, 4))));
}

#[test]
fn a_scalar_op_with_a_memory_source_loads_exactly_the_lane() {
    let ir = lift(64, |a| a.addsd(xmm0, qword_ptr(rax)));
    let load = ir.ops().map(|(_, o)| o).find(|o| o.code == OpCode::Load).expect("есть Load");
    let loaded = load.output.expect("Load даёт значение");
    assert_eq!(loaded.size, 8);
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(regfile::xmm(0).offset, 8), loaded]);
}

#[test]
fn a_mixed_width_conversion_reads_one_lane_and_writes_another() {
    // `cvtss2sd` читает четыре байта источника и пишет восемь в приёмник;
    // старшие байты приёмника сохраняются, поэтому его прежняя дорожка —
    // тоже вход (декодер честно говорит `ReadWrite`).
    let ir = lift(64, |a| a.cvtss2sd(xmm0, xmm1));
    let op = the_intrinsic(&ir);
    let x0 = regfile::xmm(0);
    let x1 = regfile::xmm(1);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x0.offset, 8), Varnode::reg(x1.offset, 4)]);
    let result = op.output.expect("пишет");
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, Varnode::reg(x0.offset, 8))));

    let ir = lift(64, |a| a.cvtsd2ss(xmm0, xmm1));
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x0.offset, 4), Varnode::reg(x1.offset, 8)]);
}

#[test]
fn a_conversion_to_a_general_register_reads_a_lane_and_writes_the_whole_register() {
    let ir = lift(64, |a| a.cvttsd2si(rax, xmm0));
    let op = the_intrinsic(&ir);
    // `rax` — только приёмник: читать его значило бы выдумать зависимость.
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(regfile::xmm(0).offset, 8)]);
    let result = op.output.expect("пишет");
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, Varnode::reg(0, 8))));

    // 32-битный приёмник в 64-битном режиме расширяется нулями.
    let ir = lift(64, |a| a.cvttsd2si(ecx, xmm0));
    let result = the_intrinsic(&ir).output.expect("пишет");
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::IntZExt, Varnode::reg(8, 8))));
}

#[test]
fn a_conversion_from_a_general_register_reads_it_whole() {
    let ir = lift(64, |a| a.cvtsi2sd(xmm0, rax));
    let op = the_intrinsic(&ir);
    let x0 = regfile::xmm(0);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x0.offset, 8), Varnode::reg(0, 8)]);
    let result = op.output.expect("пишет");
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, Varnode::reg(x0.offset, 8))));
}

#[test]
fn a_conversion_from_integer_memory_loads_the_integer_width_not_a_lane() {
    // `cvtsi2sd xmm, m32`: источник — целое, четыре байта, и дорожка есть
    // только у приёмника. Ревью нашло отказ здесь: дорожка `sd` (8)
    // приписывалась и целому операнду, и `m32` не проходил сверку ширины.
    let ir = lift(64, |a| a.cvtsi2sd(xmm0, dword_ptr(rax)));
    let load = ir.ops().map(|(_, o)| o).find(|o| o.code == OpCode::Load).expect("есть Load");
    let loaded = load.output.expect("Load даёт значение");
    assert_eq!(loaded.size, 4);
    let op = the_intrinsic(&ir);
    let x0 = regfile::xmm(0);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x0.offset, 8), loaded]);
    let result = op.output.expect("пишет");
    assert_eq!(result.size, 8);
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, Varnode::reg(x0.offset, 8))));

    // И в другую сторону: `cvttss2si r32, m32` грузит дорожку `ss`, а
    // пишет целый регистр.
    let ir = lift(32, |a| a.cvttss2si(eax, dword_ptr(eax)));
    let load = ir.ops().map(|(_, o)| o).find(|o| o.code == OpCode::Load).expect("есть Load");
    assert_eq!(load.output.expect("Load даёт значение").size, 4);
    let result = the_intrinsic(&ir).output.expect("пишет");
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, EAX)));
}

#[test]
fn int3_is_an_intrinsic_without_an_output() {
    let ir = lift(64, |a| a.int3());
    let op = the_intrinsic(&ir);
    assert!(op.output.is_none());
    assert!(op.inputs.is_empty());
    assert_eq!(ir.len(), 1, "кроме самого узла — ничего");
}

#[test]
fn int_n_carries_its_vector_as_a_one_byte_constant() {
    let ir = lift(64, |a| a.int(0x29));
    let op = the_intrinsic(&ir);
    assert!(op.output.is_none());
    assert_eq!(op.inputs.as_slice(), &[Varnode::constant(0x29, 1)]);
}

#[test]
fn the_id_is_the_encoding_and_names_back_to_it() {
    let ir = lift(64, |a| a.cvtsi2sd(xmm0, rax));
    let OpCode::Intrinsic(id) = the_intrinsic(&ir).code else { unreachable!() };
    assert_eq!(X86Lifter::intrinsic_name(id).as_deref(), Some("Cvtsi2sd_xmm_rm64"));

    // Та же мнемоника, другая кодировка — другой интринсик: `r32` и `r64`
    // читают разное число байт, и склеивать их по имени значило бы врать.
    let ir = lift(32, |a| a.cvtsi2sd(xmm0, eax));
    let OpCode::Intrinsic(id32) = the_intrinsic(&ir).code else { unreachable!() };
    assert_ne!(id32, id);
    assert_eq!(X86Lifter::intrinsic_name(id32).as_deref(), Some("Cvtsi2sd_xmm_rm32"));

    assert_eq!(X86Lifter::intrinsic_name(IntrinsicId(u32::MAX)), None);
}

#[test]
fn hints_produce_nothing_and_are_not_refused() {
    type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;
    let hints: &[(&str, Build)] = &[
        ("pause", |a| a.pause()),
        ("lfence", |a| a.lfence()),
        ("mfence", |a| a.mfence()),
        ("sfence", |a| a.sfence()),
        ("prefetchw", |a| a.prefetchw(byte_ptr(rax))),
        ("prefetcht0", |a| a.prefetcht0(byte_ptr(rax))),
        ("prefetchnta", |a| a.prefetchnta(byte_ptr(rax))),
        ("endbr64", |a| a.endbr64()),
        ("endbr32", |a| a.endbr32()),
    ];
    for (name, f) in hints {
        let ir = lift(64, f);
        assert!(ir.is_empty(), "{name}: подсказка дала операции");
    }
}

#[test]
fn ucomisd_writes_the_three_flags_it_defines_and_clears_the_rest() {
    let ir = lift(64, |a| a.ucomisd(xmm0, xmm1));
    let op = the_intrinsic(&ir);
    let x0 = regfile::xmm(0);
    let x1 = regfile::xmm(1);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x0.offset, 8), Varnode::reg(x1.offset, 8)]);
    // Ни один xmm не пишется: результат сравнения — только флаги.
    assert!(!ir.ops().any(|(_, o)| o.output.is_some_and(|v| v.offset >= regfile::XMM_BASE)));

    let result = op.output.expect("флаги — выход");
    assert_eq!(result.size, 3);
    for f in [regfile::ZF, regfile::PF, regfile::CF] {
        assert!(
            ir.ops().any(|(_, o)| o.output == Some(f) && o.code == OpCode::Copy),
            "{f} не записан"
        );
    }
    for f in [regfile::OF, regfile::SF, regfile::AF] {
        assert!(
            ir.ops().any(|(_, o)| o.output == Some(f) && o.inputs[0] == Varnode::constant(0, 1)),
            "{f} не обнулён"
        );
    }
}

#[test]
fn comiss_compares_four_byte_lanes() {
    let ir = lift(32, |a| a.comiss(xmm4, xmm5));
    let op = the_intrinsic(&ir);
    assert_eq!(
        op.inputs.as_slice(),
        &[Varnode::reg(regfile::xmm(4).offset, 4), Varnode::reg(regfile::xmm(5).offset, 4)]
    );
}

#[test]
fn packed_ops_take_whole_registers_and_immediates_as_bytes() {
    let ir = lift(64, |a| a.pshufd(xmm0, xmm1, 0x1b));
    let op = the_intrinsic(&ir);
    // Приёмник `pshufd` только пишется: декодер говорит `Write`, и прежнее
    // содержимое xmm0 входом не становится.
    assert_eq!(op.inputs.as_slice(), &[regfile::xmm(1), Varnode::constant(0x1b, 1)]);
    let result = op.output.expect("пишет");
    assert_eq!(result.size, 16);
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, regfile::xmm(0))));

    let ir = lift(64, |a| a.psrldq(xmm7, 4));
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs.as_slice(), &[regfile::xmm(7), Varnode::constant(4, 1)]);

    let ir = lift(64, |a| a.paddq(xmm0, xmmword_ptr(rcx)));
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs[0], regfile::xmm(0));
    assert_eq!(op.inputs[1].size, 16);
    assert_eq!(op.inputs[1].space, Space::Temp);
}

#[test]
fn a_mask_move_writes_a_general_register_from_a_whole_xmm() {
    let ir = lift(64, |a| a.pmovmskb(eax, xmm3));
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs.as_slice(), &[regfile::xmm(3)]);
    let result = op.output.expect("пишет");
    assert_eq!(result.size, 4);
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::IntZExt, Varnode::reg(0, 8))));

    let ir = lift(32, |a| a.movmskps(edx, xmm1));
    let result = the_intrinsic(&ir).output.expect("пишет");
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::Copy, EDX)));
}

#[test]
fn mov_from_a_segment_register_is_an_intrinsic_with_no_inputs_and_the_destination_as_output() {
    // `mov eax, ds` (Mov_r32m16_Sreg). Селектор приходит извне модели:
    // входов нет, выход — приёмник, память не тронута.
    let ir = lift(64, |a| a.mov(eax, ds));
    let op = the_intrinsic(&ir);
    assert!(op.inputs.is_empty(), "селектор не читает ничего из модели");
    let result = op.output.expect("пишет");
    // В регистр — расширенный селектор, как у процессора: `eax` в 64-битном
    // режиме обнуляет верхнюю половину `rax`.
    assert_eq!(result.size, 4);
    assert_eq!(piece_lands_in(&ir, result, 0), Some((OpCode::IntZExt, Varnode::reg(0, 8))));
}

#[test]
fn mov_a_segment_register_to_memory_is_narrower_and_touches_no_register() {
    // `mov word ptr [rax], fs` (Mov_rm16_Sreg) — приёмник шириной два байта, в
    // память; регистровый файл узел не трогает вовсе.
    let ir = lift(64, |a| a.mov(word_ptr(rax), fs));
    let op = the_intrinsic(&ir);
    assert!(op.inputs.is_empty());
    let result = op.output.expect("пишет");
    assert_eq!(result.size, 2);
    assert!(ir.ops().any(|(_, o)| o.code == OpCode::Store));
    assert!(!ir.ops().any(|(_, o)| o.output.is_some_and(|v| v.space == Space::Register)));
}

#[test]
fn the_sse_cmpsd_is_an_intrinsic_and_the_string_one_is_not() {
    let ir = lift(64, |a| a.cmpsd_3(xmm0, xmm1, 2));
    let op = the_intrinsic(&ir);
    let x0 = regfile::xmm(0);
    assert_eq!(
        op.inputs.as_slice(),
        &[
            Varnode::reg(x0.offset, 8),
            Varnode::reg(regfile::xmm(1).offset, 8),
            Varnode::constant(2, 1)
        ]
    );
    let OpCode::Intrinsic(id) = op.code else { unreachable!() };
    assert_eq!(X86Lifter::intrinsic_name(id).as_deref(), Some("Cmpsd_xmm_xmmm64_imm8"));

    // Строковая `cmpsd` — та же мнемоника, другая кодировка: она поднята
    // честно, и интринсика в ней нет.
    let ir = lift(64, |a| a.cmpsd());
    assert!(!ir.ops().any(|(_, o)| matches!(o.code, OpCode::Intrinsic(_))));
    assert!(!ir.is_empty());
}

#[test]
fn the_mxcsr_word_is_stored_and_loaded_as_an_opaque_node() {
    // `stmxcsr [rsp+8]`: входов нет, выход — четыре байта в память.
    let ir = lift(64, |a| a.stmxcsr(dword_ptr(rsp + 8)));
    let op = the_intrinsic(&ir);
    assert!(op.inputs.is_empty(), "{:?}", op.inputs);
    let result = op.output.expect("stmxcsr пишет слово");
    assert_eq!(result.size, 4);
    // Кусок со смещения 0 уходит в `Store` (у него два входа: адрес и
    // значение, — `piece_lands_in` ждёт одного и здесь не годится).
    let piece = ir
        .ops()
        .map(|(_, op)| op)
        .find(|op| op.code == OpCode::SubPiece && op.inputs[0] == result)
        .and_then(|op| op.output)
        .expect("кусок вырезан");
    assert!(
        ir.ops().any(|(_, op)| op.code == OpCode::Store && op.inputs.contains(&piece)),
        "кусок уходит в память"
    );
    // `ldmxcsr [rsp+8]`: один вход из памяти, выхода нет.
    let ir = lift(64, |a| a.ldmxcsr(dword_ptr(rsp + 8)));
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs.len(), 1);
    assert_eq!(op.inputs[0].size, 4);
    assert!(op.output.is_none());
}

/// `scalar_fp::compare_flag` names the bytes of a compare's output; this is
/// the order the lifter actually writes them in.
#[test]
fn a_scalar_compare_writes_cf_pf_zf_in_the_order_compare_flag_names() {
    use vect_lift::x86::scalar_fp::{FpFlag, FpOp, compare_flag, scalar_fp};
    let ir = lift(64, |a| a.ucomisd(xmm0, xmm1));
    let op = the_intrinsic(&ir);
    let OpCode::Intrinsic(id) = op.code else { unreachable!() };
    assert_eq!(scalar_fp(id), Some(FpOp::Compare { width: 8 }));
    let result = op.output.expect("compare has an output");
    assert_eq!(result.size, 3, "three flag bytes");
    for (off, flag, reg) in [
        (0, FpFlag::Carry, regfile::CF),
        (1, FpFlag::Parity, regfile::PF),
        (2, FpFlag::Zero, regfile::ZF),
    ] {
        assert_eq!(compare_flag(off), Some(flag));
        assert_eq!(piece_lands_in(&ir, result, off), Some((OpCode::Copy, reg)), "byte {off}");
    }
}
