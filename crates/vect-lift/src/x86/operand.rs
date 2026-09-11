use iced_x86::{Instruction, OpKind};
use vect_ir::{FuncIr, Op, OpCode, Varnode};

use super::regfile;
use crate::LiftError;

/// Выдача операций с раздачей временных варнодов.
///
/// Существует потому, что почти каждая инструкция заводит промежуточные
/// величины, и раздавать им смещения вручную — верный способ переиспользовать
/// одно дважды.
pub struct Emitter<'a> {
    pub ir: &'a mut FuncIr,
    pub addr: u64,
    next_temp: u64,
}

impl<'a> Emitter<'a> {
    pub fn new(ir: &'a mut FuncIr, addr: u64) -> Self {
        Self { ir, addr, next_temp: 0 }
    }

    /// Свежий временный варнод указанного размера.
    pub fn temp(&mut self, size: u16) -> Varnode {
        let vn = Varnode::temp(self.next_temp, size);
        // Шаг в 16 байт, чтобы соседние временные никогда не перекрывались,
        // какой бы ширины ни были.
        self.next_temp += 16;
        vn
    }

    pub fn push(&mut self, op: Op) {
        self.ir.push(self.addr, op);
    }

    /// `out = op(a, b)`.
    pub fn binary(&mut self, code: OpCode, out: Varnode, a: Varnode, b: Varnode) {
        self.push(Op::with_output(code, out, &[a, b]));
    }

    /// `out = op(a)`.
    pub fn unary(&mut self, code: OpCode, out: Varnode, a: Varnode) {
        self.push(Op::with_output(code, out, &[a]));
    }
}

/// Размер операнда в байтах.
fn op_size(insn: &Instruction, i: u32) -> Option<u16> {
    match insn.op_kind(i) {
        OpKind::Register => regfile::varnode_of(insn.op_register(i)).map(|v| v.size),
        OpKind::Memory => match insn.memory_size().size() {
            0 => None,
            n => u16::try_from(n).ok(),
        },
        _ => None,
    }
}

/// Вычислить эффективный адрес операнда памяти в свежий временный варнод.
///
/// Адрес считается в VIR, а не в лифтере: смещение и масштаб лифтер знает,
/// а содержимое базы и индекса — нет.
pub fn effective_address(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    ptr_size: u16,
) -> Result<Varnode, LiftError> {
    let mnemonic = format!("{:?}", insn.mnemonic());
    let addr = e.temp(ptr_size);

    // Сегментный префикс молчаливо выбрасывать нельзя. `gs:[0x30]` — это не
    // линейный адрес 0x30, а смещение от базы сегмента, которую эта стадия не
    // моделирует вовсе. Разница не теоретическая: по `gs:[0x30]` лежит TEB, а
    // по `gs:[0x28]` — стековый маркер, и в прологах MSVC под x64 они
    // встречаются постоянно. Подъём без префикса дал бы чтение по адресу 0x30
    // с тем же уверенным видом, что и настоящее.
    //
    // Отказ, а не догадка: базы сегментов — работа A2b, и до тех пор честнее
    // сказать «не умею», чем посчитать не тот адрес.
    if insn.segment_prefix() != iced_x86::Register::None {
        return Err(LiftError::Unsupported(format!(
            "{mnemonic} с сегментным префиксом {:?}",
            insn.segment_prefix()
        )));
    }

    let base = insn.memory_base();
    let index = insn.memory_index();
    let disp = insn.memory_displacement64();

    // RIP-относительная адресация: iced уже сложила смещение с адресом
    // следующей инструкции, так что здесь это просто константа.
    if base == iced_x86::Register::RIP || base == iced_x86::Register::EIP {
        e.unary(OpCode::Copy, addr, Varnode::constant(disp, ptr_size));
        return Ok(addr);
    }

    // Префикс переопределения размера адреса (`0x67`) заставляет декодер
    // отдавать базу и индекс 32-битными именами, а считать адрес всё равно
    // пришлось бы в указательной ширине. Смешивать варноды разной ширины в
    // одном сложении — значит посчитать неверный адрес молча, поэтому такая
    // форма отвергается. Поддержка адресации с переопределением — работа A2b;
    // до тех пор лучше отказ, чем правдоподобный неверный адрес.
    for reg in [base, index] {
        if reg != iced_x86::Register::None {
            let width = regfile::varnode_of(reg).map_or(0, |v| v.size);
            if width != ptr_size {
                return Err(LiftError::Unsupported(format!(
                    "{mnemonic} with an address-size override"
                )));
            }
        }
    }

    let mut have_term = false;

    if base != iced_x86::Register::None {
        let b = regfile::varnode_of(base).ok_or_else(|| LiftError::UnsupportedOperand {
            mnemonic: mnemonic.clone(),
            index: 0,
        })?;
        e.unary(OpCode::Copy, addr, b);
        have_term = true;
    }

    if index != iced_x86::Register::None {
        let idx = regfile::varnode_of(index).ok_or_else(|| LiftError::UnsupportedOperand {
            mnemonic: mnemonic.clone(),
            index: 0,
        })?;
        let scaled = e.temp(ptr_size);
        e.binary(
            OpCode::IntMult,
            scaled,
            idx,
            Varnode::constant(u64::from(insn.memory_index_scale()), ptr_size),
        );
        if have_term {
            e.binary(OpCode::IntAdd, addr, addr, scaled);
        } else {
            e.unary(OpCode::Copy, addr, scaled);
            have_term = true;
        }
    }

    if disp != 0 || !have_term {
        let d = Varnode::constant(disp, ptr_size);
        if have_term {
            e.binary(OpCode::IntAdd, addr, addr, d);
        } else {
            e.unary(OpCode::Copy, addr, d);
        }
    }

    Ok(addr)
}

/// Прочитать операнд `i` в варнод, из которого можно считать.
///
/// Для регистра и константы это сам операнд; для памяти — свежий временный,
/// в который выдана операция `LOAD`.
pub fn read_operand(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    ptr_size: u16,
) -> Result<Varnode, LiftError> {
    let mnemonic = format!("{:?}", insn.mnemonic());
    match insn.op_kind(i) {
        OpKind::Register => regfile::varnode_of(insn.op_register(i))
            .ok_or(LiftError::UnsupportedOperand { mnemonic, index: i }),
        OpKind::Memory => {
            let size = op_size(insn, i)
                .ok_or(LiftError::UnsupportedOperand { mnemonic: mnemonic.clone(), index: i })?;
            let addr = effective_address(e, insn, ptr_size)?;
            let out = e.temp(size);
            e.unary(OpCode::Load, out, addr);
            Ok(out)
        }
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => {
            // `immediate(i)` возвращает значение уже с учётом знакового
            // расширения, которое кодировка подразумевает.
            let size = other_operand_size(insn, i, ptr_size);
            Ok(Varnode::constant(insn.immediate(i), size))
        }
        _ => Err(LiftError::UnsupportedOperand { mnemonic, index: i }),
    }
}

/// Ширина, в которой надо читать непосредственный операнд: та же, что у
/// операнда, с которым он считается.
fn other_operand_size(insn: &Instruction, i: u32, ptr_size: u16) -> u16 {
    let other = if i == 0 { 1 } else { 0 };
    // У одноместной инструкции с непосредственным операндом второго операнда
    // нет, и спрашивать его вид — это `debug_assert` внутри декодера. Ширина
    // указателя тут верный ответ по умолчанию.
    if other >= insn.op_count() {
        return ptr_size;
    }
    op_size(insn, other).unwrap_or(ptr_size)
}

/// Записать `value` в операнд `i`.
///
/// Для 32-битного регистрового приёмника в 64-битном режиме запись расширяется
/// нулями до полной восьмёрки — правило x86-64, выраженное как расширение, а
/// не как особый случай.
pub fn write_operand(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    value: Varnode,
    ptr_size: u16,
    bits: u32,
) -> Result<(), LiftError> {
    let mnemonic = format!("{:?}", insn.mnemonic());
    match insn.op_kind(i) {
        OpKind::Register => {
            let reg = insn.op_register(i);
            let dst = regfile::varnode_of(reg)
                .ok_or(LiftError::UnsupportedOperand { mnemonic, index: i })?;
            // Про общий регистр, а не про ширину: `EIP` тоже четырёхбайтовый,
            // и обнулять «старшую половину» ему нечего.
            if bits == 64 && dst.size == 4 && regfile::is_general_purpose(reg) {
                let full = Varnode::reg(dst.offset, 8);
                e.unary(OpCode::IntZExt, full, value);
            } else {
                e.unary(OpCode::Copy, dst, value);
            }
            Ok(())
        }
        OpKind::Memory => {
            let addr = effective_address(e, insn, ptr_size)?;
            e.push(Op::new(OpCode::Store, &[addr, value]));
            Ok(())
        }
        _ => Err(LiftError::UnsupportedOperand { mnemonic, index: i }),
    }
}
