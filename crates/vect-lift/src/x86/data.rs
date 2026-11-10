use iced_x86::{Code, Instruction, Mnemonic, Register};
use vect_ir::{Op, OpCode, Varnode};

use super::alu::{alu_result_flags, aux_flag};
use super::operand::{
    Emitter, effective_address, read_operand, read_place, write_operand, write_place,
    write_register,
};
use super::regfile::{self, CF, DF, OF};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_data(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        // RSP лежит по смещению 4 * 8 — в порядке кодирования x86.
        // Ширина — указательная: в 32-битном режиме это ESP, то же смещение.
        let sp = Varnode::reg(32, ptr);

        match insn.mnemonic() {
            Mnemonic::Mov => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                write_operand(&mut e, insn, 0, src, ptr, bits)
            }
            Mnemonic::Lea => {
                // Единственная инструкция, которой нужен адрес, а не то, что
                // по нему лежит.
                let addr = effective_address(&mut e, insn, ptr)?;
                // SDM: адрес считается в ширине указателя, но в приёмник
                // кладётся обрезанным до ширины операнда — а не как есть.
                // Для тридцатидвухбитного имени в 64-битном режиме это
                // расхождение подряд: `write_register` увидел бы восемь байт
                // с ещё не обрезанной верхней половиной адреса и «зеро-
                // расширил» бы восемь байт в восемь — операцию без единого
                // действия, вместо настоящего обрезания до четырёх байт с
                // последующим расширением. Для шестнадцатибитного имени
                // ширина в write_operand и так режет ровно нужные два байта
                // маскированием на выходе — там обрезание уже верное; здесь
                // оно нужно явно только потому, что следом идёт зеро-
                // расширение, а не обычная запись.
                let dst = regfile::varnode_of(insn.op_register(0)).ok_or_else(|| {
                    LiftError::UnsupportedOperand {
                        mnemonic: format!("{:?}", insn.mnemonic()),
                        index: 0,
                    }
                })?;
                let value = if dst.size < ptr {
                    let narrowed = e.temp(dst.size);
                    e.binary(OpCode::SubPiece, narrowed, addr, Varnode::constant(0, 1));
                    narrowed
                } else {
                    addr
                };
                write_operand(&mut e, insn, 0, value, ptr, bits)
            }
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                let dst = regfile::varnode_of(insn.op_register(0)).ok_or_else(|| {
                    LiftError::UnsupportedOperand {
                        mnemonic: format!("{:?}", insn.mnemonic()),
                        index: 0,
                    }
                })?;
                let widened = e.temp(dst.size);
                let code = if insn.mnemonic() == Mnemonic::Movzx {
                    OpCode::IntZExt
                } else {
                    OpCode::IntSExt
                };
                e.unary(code, widened, src);
                write_operand(&mut e, insn, 0, widened, ptr, bits)
            }
            Mnemonic::Push => {
                let step = stack_delta(insn)?;
                let width = slot_width(insn, step)?;
                // Непосредственный операнд — единственный, чья ширина не
                // совпадает с ячейкой: `push 5` кодирует один байт, а кладёт
                // целое слово. Декодер уже расширил значение по знаку до той
                // ширины, которую подразумевает кодировка, так что здесь
                // нужна только верная бирка размера, а не расширяющая
                // операция.
                //
                // Через `read_operand` этот путь не идёт намеренно: ширину
                // непосредственного он берёт у второго операнда, а у `push`
                // второго нет, и получается указательная ширина вместо
                // ячейки. Для 16-битной формы это была бы бирка «восемь
                // байт» на двухбайтовой ячейке — арифметика интерпретатора
                // погасила бы ошибку сама, и место осталось бы верным по
                // случайности.
                let value = if is_immediate(insn.op_kind(0)) {
                    Varnode::constant(insn.immediate(0), width)
                } else {
                    // У регистровой и памятной форм ширина обязана совпасть
                    // с шагом. Если однажды не совпадёт — это смена правил
                    // кодирования, и о ней надо узнать отказом, а не тихим
                    // сдвигом байтов.
                    let read = read_operand(&mut e, insn, 0, ptr)?;
                    if read.size != width {
                        return Err(LiftError::UnsupportedOperand {
                            mnemonic: format!("{:?}", insn.mnemonic()),
                            index: 0,
                        });
                    }
                    read
                };
                // Значение снимается ДО сдвига указателя — всегда, а не
                // только когда операнд мог оказаться самим указателем.
                // `push rsp` кладёт на стек то, чем указатель был до
                // инструкции; это оговорено прямо, и порядок «сдвинуть,
                // потом прочитать» даёт здесь число на ширину шага меньше.
                //
                // Снимок безусловный, потому что условный был бы верен по
                // разбору случаев, а разбор случаев в этом файле уже один раз
                // оказался неполным. Одна лишняя операция закрывает весь
                // класс: памятная форма и так читалась заранее собственным
                // `Load`, непосредственная — константа, а регистровая ровно
                // за этим сюда и пришла.
                let snapshot = e.temp(width);
                e.unary(OpCode::Copy, snapshot, value);

                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, snapshot]));
                Ok(())
            }
            Mnemonic::Pop => {
                let step = stack_delta(insn)?;
                let width = slot_width(insn, step)?;
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                let value = e.temp(width);
                e.unary(OpCode::Load, value, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                write_operand(&mut e, insn, 0, value, ptr, bits)
            }
            Mnemonic::Leave => {
                // `rsp = rbp; pop rbp`. SDM разводит здесь две ширины: копия
                // указателя идёт в ширине адреса стека, а `pop` — в ширине
                // операнда. У `leaveq` и `leaved` они совпадают; расходятся
                // только у формы с префиксом `66`, где `rsp = rbp` целиком, а
                // со стека снимается двухбайтовый `bp`. Взять одну ширину на
                // обе операции значило бы для неё скопировать два байта
                // указателя вместо восьми.
                //
                // Ширина ячейки — не из `stack_delta`, как у `pop`: у `leave`
                // сдвиг указателя не число, а `rbp - rsp + ячейка`, и в
                // таблице шагов iced его нет — декодер отвечает нулём, то
                // есть отказом. Но ту же ширину декодер называет прямо в
                // имени кодировки, и это та же таблица, из которой её
                // берёт remu64.
                let width: u16 = match insn.code() {
                    Code::Leavew => 2,
                    Code::Leaved => 4,
                    Code::Leaveq => 8,
                    other => {
                        return Err(LiftError::Unsupported(format!(
                            "{other:?}: неизвестная форма leave"
                        )));
                    }
                };
                e.unary(OpCode::Copy, sp, Varnode::reg(40, ptr));
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                let value = e.temp(width);
                e.unary(OpCode::Load, value, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(u64::from(width), sp.size));
                // Прямой `Copy`, а не `write_register`: у `leave` нет операнда,
                // по которому регистр можно назвать, а четырёхбайтовый `ebp`
                // здесь бывает только в 32-битном режиме, где обнулять нечего.
                e.unary(OpCode::Copy, Varnode::reg(40, width), value);
                Ok(())
            }
            Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cwd => {
                // `rdx:rax = SExt(rax)`. Младшая половина — то, что в `rax`
                // уже лежит, её не трогают; в `rdx` уходит старшая половина
                // расширения. Регистр назван по имени, а не смещением: в
                // 64-битном режиме запись в `edx` обнуляет верх `rdx`, и
                // решает это `write_register`, а не эта ветка.
                let (w, dx) = match insn.mnemonic() {
                    Mnemonic::Cwd => (2, Register::DX),
                    Mnemonic::Cdq => (4, Register::EDX),
                    _ => (8, Register::RDX),
                };
                let wide = e.temp(w * 2);
                e.unary(OpCode::IntSExt, wide, Varnode::reg(0, w));
                let hi = e.temp(w);
                e.binary(OpCode::SubPiece, hi, wide, Varnode::constant(u64::from(w), 1));
                write_register(&mut e, dx, hi, bits).ok_or_else(|| unmodelled(insn, dx))
            }
            Mnemonic::Cdqe | Mnemonic::Cwde | Mnemonic::Cbw => {
                // `rax = SExt(eax)` и уже: расширение внутри одного регистра.
                let (from, to, ax) = match insn.mnemonic() {
                    Mnemonic::Cbw => (1, 2, Register::AX),
                    Mnemonic::Cwde => (2, 4, Register::EAX),
                    _ => (4, 8, Register::RAX),
                };
                let widened = e.temp(to);
                e.unary(OpCode::IntSExt, widened, Varnode::reg(0, from));
                write_register(&mut e, ax, widened, bits).ok_or_else(|| unmodelled(insn, ax))
            }
            Mnemonic::Xchg => {
                // Оба операнда читаются до любой записи: первая запись меняет
                // регистр, который может быть и вторым операндом, и частью
                // его адреса. Флагов у `xchg` нет — ни одного.
                let a = read_place(&mut e, insn, 0, ptr)?;
                let b = read_place(&mut e, insn, 1, ptr)?;
                same_width(insn, a.value, b.value)?;
                // Снимки нужны регистровой форме: после записи в `rax`
                // варнод `rax` читался бы уже новым. Безусловные — по той же
                // причине, что у `push`: разбор случаев здесь уже подводил.
                let old_a = e.temp(a.value.size);
                let old_b = e.temp(b.value.size);
                e.unary(OpCode::Copy, old_a, a.value);
                e.unary(OpCode::Copy, old_b, b.value);
                write_place(&mut e, insn, 0, &a, old_b, ptr, bits)?;
                write_place(&mut e, insn, 1, &b, old_a, ptr, bits)
            }
            Mnemonic::Xadd => {
                let dst = read_place(&mut e, insn, 0, ptr)?;
                let src = read_place(&mut e, insn, 1, ptr)?;
                same_width(insn, dst.value, src.value)?;
                let old = e.temp(dst.value.size);
                e.unary(OpCode::Copy, old, dst.value);
                let sum = e.temp(dst.value.size);
                e.binary(OpCode::IntAdd, sum, dst.value, src.value);
                // Флаги — ровно как у `add`, от тех же двух слагаемых.
                e.binary(OpCode::IntCarry, CF, dst.value, src.value);
                e.binary(OpCode::IntSCarry, OF, dst.value, src.value);
                aux_flag(&mut e, dst.value, src.value, false);
                alu_result_flags(&mut e, sum);
                // Порядок записей — из SDM: сначала `SRC = DEST`, потом
                // `DEST = TEMP`. Он не формальность: когда оба операнда —
                // один регистр, `xadd rax, rax` удваивает его, потому что
                // сумма ложится последней. Обратный порядок вернул бы старое
                // значение и совпал бы с эмулятором на всех формах, кроме
                // этой.
                write_place(&mut e, insn, 1, &src, old, ptr, bits)?;
                write_place(&mut e, insn, 0, &dst, sum, ptr, bits)
            }
            Mnemonic::Bswap => {
                let a = read_operand(&mut e, insn, 0, ptr)?;
                // Двухбайтовая форма кодируется, но SDM оставляет её результат
                // неопределённым. Любая эмиссия была бы догадкой о конкретном
                // процессоре — отказ.
                if a.size != 4 && a.size != 8 {
                    return Err(LiftError::Unsupported(format!(
                        "{:?}: результат для ширины {} не определён",
                        insn.mnemonic(),
                        a.size
                    )));
                }
                // Байты вырезаются `SubPiece` от младшего к старшему и
                // приклеиваются `Piece` справа: то, что уже собрано, — это
                // младшие байты источника, и в результате они старшие.
                let mut acc: Option<Varnode> = None;
                for i in 0..a.size {
                    let byte = e.temp(1);
                    e.binary(OpCode::SubPiece, byte, a, Varnode::constant(u64::from(i), 1));
                    acc = Some(match acc {
                        None => byte,
                        Some(prev) => {
                            let glued = e.temp(prev.size + 1);
                            e.binary(OpCode::Piece, glued, prev, byte);
                            glued
                        }
                    });
                }
                let reversed = acc.expect("ширина проверена выше и не ноль");
                // 32-битный приёмник в 64-битном режиме обнуляет верх —
                // правило регистра, не инструкции, и живёт в `write_operand`.
                write_operand(&mut e, insn, 0, reversed, ptr, bits)
            }
            // Единственные, кто пишет DF: строковые его только читают, а
            // арифметика не трогает вовсе.
            Mnemonic::Cld => {
                e.unary(OpCode::Copy, DF, Varnode::constant(0, 1));
                Ok(())
            }
            Mnemonic::Std => {
                e.unary(OpCode::Copy, DF, Varnode::constant(1, 1));
                Ok(())
            }
            // CF целиком: `clc`/`stc` пишут константу, `cmc` — отрицание.
            // Прочие флаги не трогают.
            Mnemonic::Clc => {
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                Ok(())
            }
            Mnemonic::Stc => {
                e.unary(OpCode::Copy, CF, Varnode::constant(1, 1));
                Ok(())
            }
            Mnemonic::Cmc => {
                e.unary(OpCode::BoolNot, CF, CF);
                Ok(())
            }
            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }

    /// `setcc r/m8`: единица или ноль в байт по условию. Флагов не пишет.
    pub(super) fn lift_setcc(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let cond = super::control::condition(&mut e, insn.condition_code())?;
        // Предикат уже однобайтовый 0/1 — ровно то, что `setcc` пишет, без
        // единого преобразования между ними.
        write_operand(&mut e, insn, 0, cond, ptr, self.bits_inner())
    }

    /// `cmovcc r, r/m`: приёмник получает источник, если условие истинно, и
    /// остаётся прежним иначе. Флагов не пишет.
    pub(super) fn lift_cmovcc(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let dst = read_operand(&mut e, insn, 0, ptr)?;
        // Источник читается безусловно, и это не упрощение: `cmov r, m` на
        // x86 обращается к памяти и при ложном условии — может дать #PF
        // там, где ветвление бы не тронуло страницу. `Load` без условия
        // говорит ровно это.
        let src = read_operand(&mut e, insn, 1, ptr)?;
        same_width(insn, dst, src)?;
        let cond = super::control::condition(&mut e, insn.condition_code())?;
        let chosen = select(&mut e, cond, src, dst);
        // Запись — всегда, а не только при истине: в 64-битном режиме
        // 32-битный приёмник обнуляет верх «regardless» (SDM) — и при лжи
        // тоже. Это правило записи в регистр, и живёт оно в `write_operand`;
        // писать старое значение назад — единственный способ дать ему
        // сработать, не заводя второй редакции. 16-битное имя при лжи
        // получает себя же, что наблюдаемо неотличимо от «не тронуто».
        write_operand(&mut e, insn, 0, chosen, ptr, bits)
    }
}

/// `cond ? a : b` для значений любой ширины, без ветвления.
///
/// IR не умеет ветвиться внутри инструкции, а `mux_flag` из сдвигов
/// умножает на предикат и потому годится лишь однобайтовым флагам. Здесь
/// маска: `0 − ZExt(cond)` — все единицы при истине, ноль при лжи, и выбор
/// сводится к `(a & mask) | (b & !mask)`. Отрицание — `IntNegate`, а не
/// вычитание из константы: это одна и та же операция, но у первой имя
/// говорит, что делается, а у второй его надо восстанавливать из нуля.
pub(super) fn select(e: &mut Emitter<'_>, cond: Varnode, a: Varnode, b: Varnode) -> Varnode {
    let width = a.size;
    let wide = e.temp(width);
    e.unary(OpCode::IntZExt, wide, cond);
    let mask = e.temp(width);
    e.unary(OpCode::IntNegate, mask, wide);
    let not_mask = e.temp(width);
    e.unary(OpCode::IntNot, not_mask, mask);
    let take_a = e.temp(width);
    e.binary(OpCode::IntAnd, take_a, a, mask);
    let keep_b = e.temp(width);
    e.binary(OpCode::IntAnd, keep_b, b, not_mask);
    let chosen = e.temp(width);
    e.binary(OpCode::IntOr, chosen, take_a, keep_b);
    chosen
}

/// Отказ для неявного регистра, которого нет в модели.
///
/// Недостижимо для `rax`/`rdx` любой ширины, но `write_register` отвечает
/// `None`, и молча выбросить его — значит завести ветку, которая однажды
/// перестанет быть недостижимой без единого предупреждения.
fn unmodelled(insn: &Instruction, reg: Register) -> LiftError {
    LiftError::Unsupported(format!("{:?}: регистр {reg:?} за пределами модели", insn.mnemonic()))
}

/// Два операнда одной ширины — иначе отказ.
///
/// Кодировка это гарантирует; проверка стоит здесь потому, что сложение или
/// обмен разной ширины были бы неверны молча, а гарантию кодировки лифтер не
/// видит — он видит только то, что отдал декодер.
fn same_width(insn: &Instruction, a: Varnode, b: Varnode) -> Result<(), LiftError> {
    if a.size != b.size {
        return Err(LiftError::Unsupported(format!(
            "{:?}: ширины операндов {} и {} разошлись",
            insn.mnemonic(),
            a.size,
            b.size
        )));
    }
    Ok(())
}

/// Непосредственный ли это операнд.
///
/// Перечисление, а не `_ => false` с комментарием: если iced заведёт новый
/// вид непосредственного, компилятор об этом не скажет, но список хотя бы
/// читается как список.
fn is_immediate(kind: iced_x86::OpKind) -> bool {
    use iced_x86::OpKind::*;
    matches!(
        kind,
        Immediate8
            | Immediate8_2nd
            | Immediate16
            | Immediate32
            | Immediate64
            | Immediate8to16
            | Immediate8to32
            | Immediate8to64
            | Immediate32to64
    )
}

/// На сколько байт инструкция двигает указатель стека — со знаком.
///
/// Не ширина режима. `push ax` двигает его на два, `ret 8` — на восемь плюс
/// восемь. Зашитая указательная ширина верна для самых частых форм и молча
/// неверна для остальных, а расхождение оракул увидит, только если тест
/// соберёт именно эту форму. Число берётся у декодера — из той же таблицы,
/// из которой его берёт remu64, так что сравнение остаётся сравнением с
/// железом, а не спором двух догадок.
///
/// Ноль означает «этой инструкции нет в таблице». Для push/pop/call/ret это
/// невозможно; если случилось — отказ, а не движение на ноль.
pub(super) fn stack_delta(insn: &Instruction) -> Result<i64, LiftError> {
    let delta = i64::from(insn.stack_pointer_increment());
    if delta == 0 {
        return Err(LiftError::Unsupported(format!(
            "{:?}: у декодера нет шага стека",
            insn.mnemonic()
        )));
    }
    Ok(delta)
}

/// Ширина ячейки, которую push кладёт, а pop забирает.
///
/// Для них она равна модулю шага: у `push`/`pop` нет формы с довеском к
/// указателю, в отличие от `ret imm16`. Поэтому помощник существует отдельно
/// и к `ret` не применяется.
fn slot_width(insn: &Instruction, step: i64) -> Result<u16, LiftError> {
    u16::try_from(step.unsigned_abs()).map_err(|_| {
        LiftError::Unsupported(format!("{:?}: шаг стека не помещается в ширину", insn.mnemonic()))
    })
}
