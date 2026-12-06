//! Сколько мнемоник лифтер поднимает — числом, а не на ощупь.
//!
//! Перепись существует, чтобы расширение покрытия в A2b было измеримым: без
//! неё «стало лучше» проверяется впечатлением.

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Instruction};
use vect_ir::{FuncIr, OpCode};
use vect_lift::Lifter;
use vect_lift::x86::X86Lifter;

mod count_cases;
mod covered;
mod flag_census;
mod hints;
mod intrinsics;
use covered::covered;
use hints::hints;
use intrinsics::intrinsics;

/// Что лифтер сделал с одной инструкцией.
///
/// Четыре исхода, а не два: «отказался», «поднял в операции», «принял, но
/// не произвёл ни одной операции» и «выдал интринсик». Третий законен для
/// `nop` и подсказок и обязан быть отличим от отказа — иначе тест,
/// названный «отказ, а не молчаливое выпадение», не умеет отличить одно от
/// другого и проходит по обоим. Четвёртый отличим от подъёма по той же
/// причине, что и в переписи по образу: узел без семантики — не подъём,
/// и считать его подъёмом значило бы отчитываться о том, чего нет.
#[derive(Debug, PartialEq, Eq)]
enum Lifted {
    Refused,
    Empty,
    Ops(usize),
    /// Сколько узлов `INTRINSIC` среди операций; обязан быть ровно один.
    Intrinsic(usize),
}

fn lift_one(bits: u32, code: &[u8]) -> Lifted {
    let mut decoder = Decoder::with_ip(bits, code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    match X86Lifter::new(bits).lift(&insn, &mut ir) {
        Err(_) => Lifted::Refused,
        Ok(()) if ir.is_empty() => Lifted::Empty,
        Ok(()) => {
            let nodes = ir.ops().filter(|(_, op)| matches!(op.code, OpCode::Intrinsic(_))).count();
            if nodes == 0 { Lifted::Ops(ir.len()) } else { Lifted::Intrinsic(nodes) }
        }
    }
}

#[test]
fn every_mnemonic_this_stage_claims_is_actually_lifted() {
    for bits in [64u32, 32] {
        let mut missing = Vec::new();
        for (name, code) in covered(bits) {
            // Ни одна мнемоника переписи не безоперационна, поэтому здесь
            // требуются именно операции: `Empty` для них — такой же провал,
            // как отказ. И `Intrinsic` — тоже: обещание этого списка —
            // подъём, а не узел с честно названными входами.
            if !matches!(lift_one(bits, &code), Lifted::Ops(_)) {
                missing.push(format!("{name} ({bits}-bit)"));
            }
        }
        assert!(missing.is_empty(), "не поднимаются: {missing:?}");
    }
}

#[test]
fn every_intrinsic_mnemonic_yields_exactly_one_opaque_node() {
    for bits in [64u32, 32] {
        let mut wrong = Vec::new();
        for (name, code) in intrinsics(bits) {
            // Ровно один узел: инструкция — одна операция, сколько бы
            // приёмников она ни раздавала. Ноль — выпадение, два — двойной
            // счёт в переписи.
            let got = lift_one(bits, &code);
            if got != Lifted::Intrinsic(1) {
                wrong.push(format!("{name} ({bits}-bit): {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "не интринсик или не один: {wrong:?}");
    }
}

#[test]
fn every_hint_is_accepted_and_produces_nothing() {
    for bits in [64u32, 32] {
        for (name, code) in hints(bits) {
            assert_eq!(lift_one(bits, &code), Lifted::Empty, "{name} ({bits}-bit)");
        }
    }
}

#[test]
fn an_instruction_outside_the_stage_is_refused_not_silently_dropped() {
    // Инструкция, выпавшая из VIR без отказа, превращается в анализ,
    // уверенно рассуждающий о коде, которого он не видел. `enter` меняет
    // указатель стека, и непрозрачный узел его бы потерял.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.enter(0x10u32, 0u32).expect("enter");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Refused);
}

#[test]
fn an_indirect_transfer_says_the_target_is_computed_not_that_it_is_zero() {
    use vect_ir::OpCode;

    // `near_branch_target()` отвечает нулём на всякий операнд, который не
    // ближний переход. Подъём, спрашивающий её не глядя, отправлял `jmp rax`
    // на адрес ноль — адреса, которого в образе не было, поданного анализу с
    // тем же видом, что и настоящий. У `call rax` при этом верно считался
    // стек, отчего подделка выглядела здоровой.
    let cases: &[(&str, &[u8], OpCode)] = &[
        ("jmp rax", &[0xFF, 0xE0], OpCode::BranchInd),
        ("jmp [rax]", &[0xFF, 0x20], OpCode::BranchInd),
        ("call rax", &[0xFF, 0xD0], OpCode::CallInd),
        ("call [rax]", &[0xFF, 0x10], OpCode::CallInd),
    ];

    for (name, code, expected) in cases {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{name}: {e}"));

        let (_, last) = ir.ops().last().expect("хоть одна операция");
        assert_eq!(last.code, *expected, "{name}: не тот опкод передачи управления");
        assert_ne!(
            last.inputs[0].space,
            vect_ir::Space::Const,
            "{name}: цель осталась константой — это и был выдуманный адрес"
        );
    }
}

#[test]
fn an_instruction_with_a_condition_code_that_does_not_branch_is_a_move_not_a_branch() {
    use vect_ir::{OpCode, Space};

    // `setcc` и `cmovcc` несут код условия и никуда не переходят. Отбор
    // условных переходов по наличию кода условия захватывал и их: `cmovs
    // eax, ecx` поднимался как `CBranch 0x0, SF` — пересылка данных,
    // превращённая в ветвление, да ещё с выдуманной целью.
    //
    // Нашлось это прогоном по настоящему notepad.exe, а не тестом: в тысяче
    // инструкций таких нашлось шесть. Пока лифтер их не умел, тест требовал
    // отказа; теперь они поднимаются, и он требует того, ради чего стоял
    // с самого начала: ни одной передачи управления в подъёме и ни одной
    // выдуманной цели. Что пересылка при этом верна, — дело оракула; здесь
    // проверяется её вид.
    //
    // Заодно — что ни одна операция не пишет во флаг: у обеих семей флаги
    // только читаются, и запись туда была бы побочным эффектом, которого у
    // процессора нет.
    let cases: &[(&str, &[u8])] = &[
        // 0f 45 c1 — cmovne eax, ecx
        ("cmovne eax, ecx", &[0x0F, 0x45, 0xC1]),
        // 0f 48 c1 — cmovs eax, ecx
        ("cmovs eax, ecx", &[0x0F, 0x48, 0xC1]),
        // 0f 95 c0 — setne al
        ("setne al", &[0x0F, 0x95, 0xC0]),
    ];
    let flags = vect_lift::x86::regfile::CF.offset..=vect_lift::x86::regfile::OF.offset;

    for (name, code) in cases {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!ir.is_empty(), "{name}: пересылка без единой операции");

        for (_, op) in ir.ops() {
            assert!(
                !matches!(
                    op.code,
                    OpCode::Branch
                        | OpCode::CBranch
                        | OpCode::BranchInd
                        | OpCode::Call
                        | OpCode::CallInd
                        | OpCode::Return
                ),
                "{name}: пересылка данных поднята как передача управления ({:?})",
                op.code
            );
            if let Some(out) = op.output {
                assert!(
                    !(out.space == Space::Register && flags.contains(&out.offset)),
                    "{name}: запись во флаг по смещению {}",
                    out.offset
                );
            }
        }
    }
}

#[test]
fn cmovcc_reads_its_memory_source_whether_or_not_it_will_use_it() {
    use vect_ir::OpCode;

    // `cmov r, m` при ложном условии на x86 всё равно обращается к памяти
    // (SDM; на невыделенной странице это #PF). Оракул этого не видит: в его
    // мире чтение без последствий, а страница всегда есть. Поэтому свойство
    // проверяется по виду подъёма: IR не умеет ветвиться внутри инструкции,
    // и `Load` в нём — безусловный по построению. Достаточно, чтобы он был.
    //
    // 48 0f 44 04 24 — cmove rax, [rsp].
    let code = [0x48, 0x0F, 0x44, 0x04, 0x24];
    let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).expect("cmove rax, [rsp]");
    assert!(
        ir.ops().any(|(_, op)| op.code == OpCode::Load),
        "источник в памяти не прочитан — а процессор его читает при любом условии"
    );
}

#[test]
fn the_loop_family_is_lifted_with_the_counter_as_its_condition() {
    use vect_ir::OpCode;
    for (name, code) in [
        ("loop", &[0xE2u8, 0x00][..]),
        ("loope", &[0xE1, 0x00]),
        ("loopne", &[0xE0, 0x00]),
        ("jrcxz", &[0xE3, 0x00]),
    ] {
        let ir = ir_of(code);
        assert!(ir.ops().any(|(_, op)| op.code == OpCode::CBranch), "{name}: нет CBranch");
        assert!(
            ir.ops().any(|(_, op)| op
                .inputs
                .iter()
                .any(|v| v.space == vect_ir::Space::Register && v.offset == 8)),
            "{name}: не читает rcx"
        );
    }
}

#[test]
fn the_string_movsd_and_the_vector_one_are_told_apart_by_encoding() {
    use vect_ir::{OpCode, Space, Varnode};
    use vect_lift::x86::regfile;

    // У iced обе — `Mnemonic::Movsd`: `a5` — `movs dword [rdi], [rsi]`, а
    // `f2 0f 10 c1` — `movsd xmm0, xmm1`. Пока строковая не поднималась,
    // тест требовал от неё отказа; теперь обе поднимаются, и проверяется,
    // что каждая ушла своей дорогой: строковая — `Load` из `rsi` и `Store`,
    // не тронув ни одного xmm; векторная — ни одного обращения к памяти.
    // Значения сверяет оракул; здесь — что диспетчер их не перепутал.
    // `cmpsd` (`a7`) — та же пара, той же проверкой, только без `Store`.
    let si_reg = Varnode::reg(48, 8);
    for (name, code, stores) in [("movsd", [0xA5], true), ("cmpsd", [0xA7], false)] {
        let ir = ir_of(&code);
        assert!(
            ir.ops().any(|(_, op)| op.code == OpCode::Load && op.inputs[0] == si_reg),
            "строковая {name}: нет чтения по rsi"
        );
        assert_eq!(
            ir.ops().any(|(_, op)| op.code == OpCode::Store),
            stores,
            "строковая {name}: запись в память не там, где ей положено быть"
        );
        let touches_xmm = ir.ops().any(|(_, op)| {
            op.output.is_some_and(|o| o.space == Space::Register && o.offset >= regfile::XMM_BASE)
        });
        assert!(!touches_xmm, "строковая {name}: запись в xmm — ушла в SSE");
    }

    let vector = ir_of(&[0xF2, 0x0F, 0x10, 0xC1]);
    assert!(!vector.is_empty(), "векторная movsd не поднялась");
    for (_, op) in vector.ops() {
        assert!(
            !matches!(op.code, OpCode::Load | OpCode::Store),
            "векторная movsd xmm, xmm обратилась к памяти — ушла в строковую"
        );
    }
}

/// Подъём одной инструкции из байтов в 64-битном режиме; отказ — паника.
fn ir_of(code: &[u8]) -> FuncIr {
    let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{code:02x?}: {e}"));
    ir
}

#[test]
fn a_rep_lift_has_the_loop_shape_the_processor_has() {
    // f3 48 ab — rep stosq. Форма: первая операция управления — CBranch на
    // next; последняя — Branch на сам адрес; между ними ровно один
    // декремент rcx. Мутация без декремента исчерпала бы топливо, без
    // проверки счётчика — не тронула бы память при rcx = 0; обе формы
    // здесь запрещены структурно, а семантика — оракулом.
    use vect_ir::{OpCode, Space};
    let ir = ir_of(&[0xF3, 0x48, 0xAB]);
    let ops: Vec<_> = ir.ops().map(|(_, op)| op.clone()).collect();
    let first_ctl = ops.iter().find(|op| op.code == OpCode::CBranch).expect("CBranch next");
    assert_eq!(first_ctl.inputs[0].offset, 0x1000 + 3, "цель — следующая инструкция");
    let last = ops.last().unwrap();
    assert_eq!(last.code, OpCode::Branch);
    assert_eq!(last.inputs[0].offset, 0x1000, "цель — сама инструкция");
    let decrements = ops
        .iter()
        .filter(|op| {
            op.code == OpCode::IntSub
                && op.output.map(|o| o.space == Space::Register && o.offset == 8).unwrap_or(false)
        })
        .count();
    assert_eq!(decrements, 1, "ровно один декремент rcx");
}

#[test]
fn a_string_op_with_an_address_size_override_or_a_segment_base_is_refused() {
    // `67 ab` — `stosd` по `edi` в 64-битном режиме. Складывать шаг с
    // половиной регистра значило бы считать не тот адрес молча — тот же
    // отказ, что у `effective_address` на префиксе `67`.
    assert_eq!(lift_one(64, &[0x67, 0xAB]), Lifted::Refused, "stosd с префиксом 67");
    // `64 a5` — `movsd` с источником `fs:[rsi]`: базу здесь никто не
    // прибавляет, и выбросить её молча нельзя.
    assert_eq!(lift_one(64, &[0x64, 0xA5]), Lifted::Refused, "movsd с fs:");
}

#[test]
fn the_mmx_forms_of_shared_mnemonics_are_refused() {
    // `pxor`, `movd`, `movq` существуют и для mm-регистров, под теми же
    // мнемониками. У MMX варнода нет, и формы с ним отказывают на операнде,
    // а не поднимаются в запись куда попало.
    let cases: &[(&str, &[u8])] = &[
        // 0f ef c1 — pxor mm0, mm1
        ("pxor mm0, mm1", &[0x0F, 0xEF, 0xC1]),
        // 0f 6e c0 — movd mm0, eax
        ("movd mm0, eax", &[0x0F, 0x6E, 0xC0]),
        // 0f 7e c0 — movd eax, mm0
        ("movd eax, mm0", &[0x0F, 0x7E, 0xC0]),
        // 0f 6f c1 — movq mm0, mm1
        ("movq mm0, mm1", &[0x0F, 0x6F, 0xC1]),
    ];
    for (name, code) in cases {
        assert_eq!(lift_one(64, code), Lifted::Refused, "{name} обязан быть отказом");
    }
}

#[test]
fn a_16_bit_bswap_is_refused_because_its_result_is_undefined() {
    // 66 0f c8 — bswap ax. Кодируется, но SDM оставляет результат
    // неопределённым; на разных процессорах он разный, и любой подъём был бы
    // догадкой об одном из них.
    assert_eq!(lift_one(64, &[0x66, 0x0F, 0xC8]), Lifted::Refused);
}

#[test]
fn a_far_transfer_is_refused_because_its_segment_is_not_modelled() {
    // У дальнего перехода есть селектор сегмента, которого стадия не знает.
    // Сделать вид, что смещения достаточно, — тот же правдоподобный неверный
    // ответ, что и ноль вместо вычисляемой цели.
    // ff /5 — jmp far [rax].
    assert_eq!(lift_one(64, &[0xFF, 0x28]), Lifted::Refused);
}

#[test]
fn a_gs_override_adds_the_segment_base_instead_of_being_dropped() {
    use vect_ir::{OpCode, Space};
    use vect_lift::x86::regfile;

    // 65 48 8b 04 25 30 00 00 00 — mov rax, gs:[0x30]. По этому адресу лежит
    // TEB, а по gs:[0x28] — стековый маркер; в прологах MSVC под x64 они
    // встречаются постоянно. Подъём, выбросивший префикс, читал бы линейный
    // адрес 0x30 с тем же уверенным видом, что и настоящее. Значение базы
    // сверяет оракул; здесь — вид подъёма: база `gs` входит в адрес ровно
    // одним сложением, и `Load` идёт не по голой константе.
    //
    // Вторая форма — RIP-относительная: у неё адрес известен декодеру
    // целиком, и ранний выход из вычисления адреса когда-то обошёл бы
    // сложение с базой. Тест держит обе на одном пути.
    let cases: &[(&str, &[u8])] = &[
        ("mov rax, gs:[0x30]", &[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00]),
        ("mov rax, gs:[rip+0x10]", &[0x65, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00]),
    ];
    for (name, code) in cases {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).unwrap_or_else(|e| panic!("{name}: {e}"));

        let reads_base = ir
            .ops()
            .filter(|(_, op)| op.inputs.contains(&regfile::GS_BASE))
            .map(|(_, op)| op.code)
            .collect::<Vec<_>>();
        assert_eq!(reads_base, [OpCode::IntAdd], "{name}: база gs должна войти в адрес один раз");
        let (_, load) = ir.ops().find(|(_, op)| op.code == OpCode::Load).expect("есть Load");
        assert_ne!(load.inputs[0].space, Space::Const, "{name}: адрес — константа, база потеряна");
    }
}

#[test]
fn ds_and_es_overrides_are_accepted_because_their_base_is_zero() {
    // 3e / 26 — явные префиксы `ds:` и `es:` перед mov rax, [rsp+0x10].
    // В плоской модели у них база ноль, и отказывать на них значило бы
    // терять обычную инструкцию из-за байта, который ничего не меняет.
    assert!(matches!(lift_one(64, &[0x3E, 0x48, 0x8B, 0x44, 0x24, 0x10]), Lifted::Ops(_)));
    assert!(matches!(lift_one(64, &[0x26, 0x48, 0x8B, 0x44, 0x24, 0x10]), Lifted::Ops(_)));
}

#[test]
fn a_nop_is_accepted_and_produces_nothing_which_is_not_the_same_as_refused() {
    // `nop` — первая инструкция стадии, законно дающая ноль операций;
    // подсказки из `hints` получили тот же исход позже. Тест закрепляет,
    // что это отдельный исход: если однажды `nop` начнёт отказываться,
    // разница будет видна здесь, а не в чужом падении.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.nop().expect("nop");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Empty);
}

#[test]
fn a_loop_with_a_16_bit_counter_is_refused() {
    // Префикс размера адреса `67` в 32-битном режиме даёт `loop`/`jcxz` с
    // 16-битным счётчиком (`cx`, не `ecx`) — `counter_of` знает только
    // 32- и 64-битный счётчик и отказывает, как задокументировано в
    // `x86/mod.rs`. `67 E2 00` — именно эта форма (`Loop_rel8_16_CX` в
    // терминах iced, если разобрать), не «обычный» `loop` с посторонним
    // байтом впереди.
    assert_eq!(lift_one(32, &[0x67, 0xE2, 0x00]), Lifted::Refused, "67 E2 00 (loop, cx)");
    assert_eq!(lift_one(32, &[0x67, 0xE3, 0x00]), Lifted::Refused, "67 E3 00 (jcxz)");
}
