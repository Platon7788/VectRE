use iced_x86::{ConditionCode, Instruction, Mnemonic, Register};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{Emitter, write_register};
use super::regfile::{CF, OF, PF, SF, ZF};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_control(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let sp = Varnode::reg(32, ptr);

        match insn.mnemonic() {
            Mnemonic::Jmp => {
                use iced_x86::OpKind;
                // Дальний jmp `seg:off` — смена режима (Mode16 ↔ Mode32).
                // Модель регистров сегмента у нас плоская; полноценная
                // поддержка mode-switch — в очереди Remu (H2). Здесь именуем
                // инструкцию: интринсик с `(selector, offset)` в качестве
                // входов, следом `Return` — CFG видит выход и не пытается
                // следовать за 32-битным смещением как за near-адресом
                // (что было бы молчаливо неверным ответом). Без этого
                // ветви `Mnemonic::Jmp` дальний вариант отказывался в
                // `transfer_target`, и census (`SysWOW64\\notepad.exe` в
                // новых Win11-обновлениях) видел `refused > 0`.
                if matches!(insn.op0_kind(), OpKind::FarBranch16 | OpKind::FarBranch32) {
                    let sel = Varnode::constant(u64::from(insn.far_branch_selector()), 2);
                    let (off_val, off_size) = match insn.op0_kind() {
                        OpKind::FarBranch16 => (u64::from(insn.far_branch16()), 2),
                        _ => (u64::from(insn.far_branch32()), 4),
                    };
                    let off = Varnode::constant(off_val, off_size);
                    e.push(Op::new(
                        OpCode::Intrinsic(vect_ir::IntrinsicId(insn.code() as u32)),
                        &[sel, off],
                    ));
                    // Return-маркер без осмысленной цели: CFG-построитель
                    // читает его как «функция здесь заканчивается».
                    e.push(Op::new(OpCode::Return, &[Varnode::constant(0, ptr)]));
                    return Ok(());
                }
                match transfer_target(&mut e, insn, ptr)? {
                    Target::Static(addr) => {
                        e.push(Op::new(OpCode::Branch, &[Varnode::constant(addr, 8)]));
                        Ok(())
                    }
                    Target::Computed(vn) => {
                        e.push(Op::new(OpCode::BranchInd, &[vn]));
                        Ok(())
                    }
                }
            }
            Mnemonic::Call => {
                // Адрес возврата ложится на стек перед передачей управления.
                // Шаг — у декодера: у ближнего вызова он совпадает с
                // указательной шириной, но пусть это будет следствием, а не
                // предположением.
                let step = super::data::stack_delta(insn)?;

                // Цель вычисляется ДО сдвига указателя: у `call [rsp+8]` она
                // лежит в стеке, и посчитать её после — значит прочитать не
                // ту ячейку. Та же ловушка, что у `push rsp`, и закрывается
                // она тем же — порядком, а не разбором случаев.
                let target = transfer_target(&mut e, insn, ptr)?;

                let ret = Varnode::constant(insn.next_ip(), ptr);
                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, ret]));
                match target {
                    Target::Static(addr) => {
                        e.push(Op::new(OpCode::Call, &[Varnode::constant(addr, 8)]))
                    }
                    Target::Computed(vn) => e.push(Op::new(OpCode::CallInd, &[vn])),
                }
                Ok(())
            }
            Mnemonic::Ret => {
                // `ret 8` — это тот же `Mnemonic::Ret`: в iced нет отдельной
                // мнемоники для формы с непосредственным операндом, есть
                // только другой `Code`. Такая инструкция снимает со стека и
                // адрес возврата, и аргументы вызывающего — соглашение
                // stdcall, то есть половина 32-битного Windows-кода. Шаг у
                // декодера уже содержит и то, и другое; указательная ширина
                // здесь была бы молчаливой недосдвижкой.
                let step = super::data::stack_delta(insn)?;
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                // Ширина адреса возврата — указательная, а не шаг: у
                // `ret imm16` шаг больше адреса.
                let target = e.temp(ptr);
                e.unary(OpCode::Load, target, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.push(Op::new(OpCode::Return, &[target]));
                Ok(())
            }
            // Семейство `loop`: условие живёт в счётчике, а не во флагах —
            // но `CBranch` принимает любой однобайтовый предикат, и
            // «условие в регистре» не причина отказа, а другая формула.
            // Прежняя редакция отказывала им; отказ, объяснённый неверно,
            // хуже отказа по имени.
            //
            // Ширина счётчика — адресная, и у `loop` мнемоника одна на обе:
            // префикс размера адреса меняет `rcx` на `ecx`, и различает их
            // только `Code` (`Loop_rel8_64_RCX` против `Loop_rel8_64_ECX`).
            // Отсюда `counter_of` — по коду, не по режиму.
            Mnemonic::Loop
            | Mnemonic::Loope
            | Mnemonic::Loopne
            | Mnemonic::Jcxz
            | Mnemonic::Jecxz
            | Mnemonic::Jrcxz => {
                let cx = counter_of(insn)?;
                let m = insn.mnemonic();
                let cond = e.temp(1);
                if matches!(m, Mnemonic::Jcxz | Mnemonic::Jecxz | Mnemonic::Jrcxz) {
                    e.binary(OpCode::IntEqual, cond, cx, Varnode::constant(0, cx.size));
                } else {
                    // Декремент — в temp, а запись счётчика — через
                    // `write_register`: у формы с префиксом размера адреса
                    // счётчик — `ecx`, и запись в него обнуляет верх `rcx`,
                    // как любая 32-битная запись. Вычесть прямо в `rcx`
                    // значило бы оставить старшие байты нетронутыми — тот же
                    // промах, что `lodsd` закрывает этой же помощницей.
                    let dec = e.temp(cx.size);
                    e.binary(OpCode::IntSub, dec, cx, Varnode::constant(1, cx.size));
                    let counter = if cx.size == 4 { Register::ECX } else { Register::RCX };
                    write_register(&mut e, counter, dec, bits).ok_or_else(|| {
                        LiftError::Unsupported(format!("{counter:?} за пределами модели"))
                    })?;
                    let nonzero = e.temp(1);
                    e.binary(OpCode::IntNotEqual, nonzero, dec, Varnode::constant(0, cx.size));
                    match m {
                        Mnemonic::Loope => e.binary(OpCode::BoolAnd, cond, nonzero, ZF),
                        Mnemonic::Loopne => {
                            let nz = e.temp(1);
                            e.unary(OpCode::BoolNot, nz, ZF);
                            e.binary(OpCode::BoolAnd, cond, nonzero, nz);
                        }
                        _ => e.unary(OpCode::Copy, cond, nonzero),
                    }
                }
                let target = Varnode::constant(insn.near_branch_target(), 8);
                e.push(Op::new(OpCode::CBranch, &[target, cond]));
                Ok(())
            }
            _ => {
                let cond = condition(&mut e, insn.condition_code())?;
                let target = Varnode::constant(insn.near_branch_target(), 8);
                e.push(Op::new(OpCode::CBranch, &[target, cond]));
                Ok(())
            }
        }
    }
}

/// Куда уходит управление: адрес, известный на месте, или величина, которую
/// придётся считать.
enum Target {
    Static(u64),
    Computed(Varnode),
}

/// Цель `jmp` или `call`, честно разобранная по виду операнда.
///
/// Существует потому, что `near_branch_target()` отвечает НУЛЁМ на всякий
/// операнд, который не является ближним переходом, — это прямо записано в
/// iced. Спрашивать её не глядя значило бы поднимать `jmp rax` и `call [rax]`
/// как переход по адресу ноль: адрес, которого в образе не было, поданный
/// анализу с тем же видом, что и настоящий. У `call rax` при этом верно
/// считается стек, отчего подделка выглядит совершенно здоровой.
///
/// `BranchInd` и `CallInd` в наборе опкодов есть с самого начала и до сих пор
/// не порождались ничем — вот их место. Куда именно уйдёт управление, решит
/// A3: здесь достаточно сказать правду о том, что адрес вычисляемый.
///
/// Дальний переход отвергается: у него есть ещё и селектор сегмента, которого
/// эта стадия не моделирует, и делать вид, что смещения достаточно, — тот же
/// самый правдоподобный неверный ответ.
fn transfer_target(e: &mut Emitter<'_>, insn: &Instruction, ptr: u16) -> Result<Target, LiftError> {
    use iced_x86::OpKind;
    match insn.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Ok(Target::Static(insn.near_branch_target()))
        }
        OpKind::Register | OpKind::Memory => {
            // Ширина цели обязана быть указательной. У дальней формы
            // (`jmp far [rax]`) операнд — тоже «память», но в нём лежат
            // смещение И селектор сегмента, то есть шесть или десять байт;
            // прочитать их как обычный указатель значило бы взять половину
            // адреса за целый. Вид операнда этих двух форм не различает —
            // различает ширина.
            let target = super::operand::read_operand(e, insn, 0, ptr)?;
            if target.size != ptr {
                return Err(LiftError::Unsupported(format!(
                    "{:?} с целью шириной {} байт вместо {ptr}",
                    insn.mnemonic(),
                    target.size
                )));
            }
            Ok(Target::Computed(target))
        }
        other => {
            Err(LiftError::Unsupported(format!("{:?} с целью вида {other:?}", insn.mnemonic())))
        }
    }
}

/// Предикат условия, собранный из флагов: однобайтовый 0 или 1.
///
/// Именно эти выражения стадия A3 будет схлопывать обратно в `a < b`: чтобы
/// схлопнуть, надо сначала записать.
///
/// Общий для трёх семейств — `jcc`, `setcc`, `cmovcc`: шестнадцать условий у
/// них одни и те же, различается лишь то, что делается с ответом. Держать
/// таблицу в одном месте — единственный способ не завести две редакции
/// знакового «меньше».
pub(super) fn condition(e: &mut Emitter<'_>, cc: ConditionCode) -> Result<Varnode, LiftError> {
    let out = e.temp(1);
    match cc {
        ConditionCode::e => e.unary(OpCode::Copy, out, ZF),
        ConditionCode::ne => e.unary(OpCode::BoolNot, out, ZF),
        ConditionCode::b => e.unary(OpCode::Copy, out, CF),
        ConditionCode::ae => e.unary(OpCode::BoolNot, out, CF),
        ConditionCode::s => e.unary(OpCode::Copy, out, SF),
        ConditionCode::ns => e.unary(OpCode::BoolNot, out, SF),
        ConditionCode::o => e.unary(OpCode::Copy, out, OF),
        ConditionCode::no => e.unary(OpCode::BoolNot, out, OF),
        ConditionCode::p => e.unary(OpCode::Copy, out, PF),
        ConditionCode::np => e.unary(OpCode::BoolNot, out, PF),
        ConditionCode::be => e.binary(OpCode::BoolOr, out, CF, ZF),
        ConditionCode::a => {
            let t = e.temp(1);
            e.binary(OpCode::BoolOr, t, CF, ZF);
            e.unary(OpCode::BoolNot, out, t);
        }
        // Знаковое «меньше» — это SF != OF. То самое выражение, из-за которого
        // псевдокод без схлопывания нечитаем.
        ConditionCode::l => e.binary(OpCode::IntNotEqual, out, SF, OF),
        ConditionCode::ge => e.binary(OpCode::IntEqual, out, SF, OF),
        ConditionCode::le => {
            let ne = e.temp(1);
            e.binary(OpCode::IntNotEqual, ne, SF, OF);
            e.binary(OpCode::BoolOr, out, ne, ZF);
        }
        ConditionCode::g => {
            let ne = e.temp(1);
            e.binary(OpCode::IntNotEqual, ne, SF, OF);
            let le = e.temp(1);
            e.binary(OpCode::BoolOr, le, ne, ZF);
            e.unary(OpCode::BoolNot, out, le);
        }
        other => return Err(LiftError::Unsupported(format!("condition {other:?}"))),
    }
    Ok(out)
}

/// Счётчик семейства `loop` — по коду, а не по режиму: префикс размера
/// адреса меняет его с `rcx` на `ecx`, и декодер это уже учёл в имени кода.
fn counter_of(insn: &Instruction) -> Result<Varnode, LiftError> {
    use iced_x86::Code;
    let size: u16 = match insn.code() {
        Code::Loop_rel8_64_RCX
        | Code::Loope_rel8_64_RCX
        | Code::Loopne_rel8_64_RCX
        | Code::Jrcxz_rel8_64 => 8,
        Code::Loop_rel8_64_ECX
        | Code::Loope_rel8_64_ECX
        | Code::Loopne_rel8_64_ECX
        | Code::Loop_rel8_32_ECX
        | Code::Loope_rel8_32_ECX
        | Code::Loopne_rel8_32_ECX
        | Code::Jecxz_rel8_64
        | Code::Jecxz_rel8_32 => 4,
        other => {
            return Err(LiftError::Unsupported(format!("{other:?}: 16-битный счётчик")));
        }
    };
    Ok(Varnode::reg(8, size))
}
