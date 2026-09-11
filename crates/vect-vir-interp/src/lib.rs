//! Интерпретатор VIR-Low.
//!
//! Не для продакшена. Он существует, чтобы оракул мог спросить «что делает
//! поднятая семантика» и сравнить ответ с настоящим процессором через remu64.
//! Позже он же достаётся деобфускации: константное свёртывание и детект
//! opaque-предикатов — это ровно «выполни кусок VIR на конкретных входах».

#![forbid(unsafe_code)]

mod eval;

use rustc_hash::FxHashMap;
use vect_ir::{Op, OpCode, Space, Varnode};

use eval::{eval, mask};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InterpError {
    #[error("cannot write to a constant")]
    WriteToConstant,
    #[error("varnode at {offset:#x}+{size} is past the end of the register file")]
    RegisterOutOfRange { offset: u64, size: u16 },
    #[error("unmapped memory at {addr:#x}")]
    Unmapped { addr: u64 },
    #[error("{code:?} expects {expected} inputs, got {got}")]
    Arity { code: OpCode, expected: usize, got: usize },
    #[error("{0:?} has no output varnode")]
    MissingOutput(OpCode),
    #[error("{0:?} is not modelled by this interpreter")]
    Unsupported(OpCode),
}

/// Состояние, на котором исполняется VIR.
///
/// Регистровый файл — плоский массив байтов, и это то, что делает субрегистры
/// бесплатными: запись в AH это запись одного байта по смещению 1, а не
/// особый случай.
pub struct Machine {
    regs: Vec<u8>,
    /// Байты памяти. Разреженно: оракул подаёт единицы страниц, а не
    /// адресное пространство.
    ram: FxHashMap<u64, u8>,
    temps: FxHashMap<u64, u64>,
    /// Куда идти дальше, если операция управления это задала.
    next: Option<u64>,
}

impl Machine {
    /// Машина с регистровым файлом в `reg_bytes` байт.
    pub fn new(reg_bytes: usize) -> Self {
        Self {
            regs: vec![0; reg_bytes],
            ram: FxHashMap::default(),
            temps: FxHashMap::default(),
            next: None,
        }
    }

    /// Куда передала управление последняя исполненная операция ветвления.
    pub fn taken_branch(&self) -> Option<u64> {
        self.next
    }

    pub fn clear_branch(&mut self) {
        self.next = None;
    }

    /// Прочитать варнод.
    pub fn read(&self, vn: &Varnode) -> Result<u64, InterpError> {
        match vn.space {
            Space::Const => Ok(mask(vn.offset, vn.size)),
            Space::Temp => Ok(mask(self.temps.get(&vn.offset).copied().unwrap_or(0), vn.size)),
            Space::Register | Space::Stack => {
                let start = usize::try_from(vn.offset).map_err(|_| {
                    InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size }
                })?;
                let end = start
                    .checked_add(usize::from(vn.size))
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let bytes = self
                    .regs
                    .get(start..end)
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                Ok(le_bytes_to_u64(bytes))
            }
            Space::Ram => {
                let mut value = 0u64;
                for i in 0..u64::from(vn.size) {
                    let at = vn
                        .offset
                        .checked_add(i)
                        .ok_or(InterpError::Unmapped { addr: vn.offset })?;
                    let byte = *self.ram.get(&at).ok_or(InterpError::Unmapped { addr: at })?;
                    value |= u64::from(byte) << (i * 8);
                }
                Ok(value)
            }
        }
    }

    /// Записать варнод. Константа не записывается.
    pub fn write(&mut self, vn: &Varnode, value: u64) -> Result<(), InterpError> {
        let value = mask(value, vn.size);
        match vn.space {
            Space::Const => Err(InterpError::WriteToConstant),
            Space::Temp => {
                self.temps.insert(vn.offset, value);
                Ok(())
            }
            Space::Register | Space::Stack => {
                let start = usize::try_from(vn.offset).map_err(|_| {
                    InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size }
                })?;
                let end = start
                    .checked_add(usize::from(vn.size))
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let slot = self
                    .regs
                    .get_mut(start..end)
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                for (i, byte) in slot.iter_mut().enumerate() {
                    *byte = (value >> (i * 8)) as u8;
                }
                Ok(())
            }
            Space::Ram => {
                // Запись в неотображённую память — ошибка, ровно как чтение.
                //
                // Асимметрия тут была бы хуже, чем кажется: оракул сравнивает
                // нас с эмулятором, который запись мимо отображения отвергает.
                // Молча приняв её, мы бы потеряли сигнал именно там, где он
                // нужен, — лифтер, посчитавший неверный адрес записи, выглядел
                // бы исправным.
                //
                // Два прохода, а не один, и это не педантизм: отказ обязан быть
                // атомарным. Проверяя и записывая в одном цикле, частично
                // отображённая запись успевала бы испортить начало и только
                // потом отказать. Обе стороны оракула сообщили бы об ошибке — и
                // разошлись бы состоянием, что для побайтового сравнения худший
                // из исходов: ошибка есть, а видна она не там.
                for i in 0..u64::from(vn.size) {
                    let at = vn
                        .offset
                        .checked_add(i)
                        .ok_or(InterpError::Unmapped { addr: vn.offset })?;
                    if !self.ram.contains_key(&at) {
                        return Err(InterpError::Unmapped { addr: at });
                    }
                }
                for i in 0..u64::from(vn.size) {
                    // Повторный `checked_add` вместо запомненного списка
                    // адресов: цикл выше уже доказал, что ни одно сложение не
                    // переполнится, а выделение памяти ради восьми чисел здесь
                    // не окупается.
                    let at = vn
                        .offset
                        .checked_add(i)
                        .ok_or(InterpError::Unmapped { addr: vn.offset })?;
                    self.ram.insert(at, (value >> (i * 8)) as u8);
                }
                Ok(())
            }
        }
    }

    /// Сделать страницу памяти доступной.
    ///
    /// Оракул подаёт ровно те страницы, которые нужны тесту: интерпретатору
    /// незачем изображать адресное пространство целиком.
    pub fn map(&mut self, addr: u64, len: usize) {
        for i in 0..len as u64 {
            if let Some(at) = addr.checked_add(i) {
                self.ram.entry(at).or_insert(0);
            }
        }
    }

    /// Исполнить одну операцию.
    pub fn step_op(&mut self, op: &Op) -> Result<(), InterpError> {
        match op.code {
            OpCode::Load => {
                let addr = self.input(op, 0)?;
                let out = op.output.ok_or(InterpError::MissingOutput(op.code))?;
                let value = self.read(&Varnode::ram(addr, out.size))?;
                self.write(&out, value)
            }
            OpCode::Store => {
                self.arity(op, 2)?;
                let addr = self.input(op, 0)?;
                let value = self.input(op, 1)?;
                let size = op.inputs[1].size;
                self.write(&Varnode::ram(addr, size), value)
            }
            OpCode::Branch | OpCode::Call => {
                let target = self.input(op, 0)?;
                self.next = Some(target);
                Ok(())
            }
            OpCode::BranchInd | OpCode::CallInd | OpCode::Return => {
                let target = self.input(op, 0)?;
                self.next = Some(target);
                Ok(())
            }
            OpCode::CBranch => {
                self.arity(op, 2)?;
                let target = self.input(op, 0)?;
                let cond = self.input(op, 1)?;
                if cond != 0 {
                    self.next = Some(target);
                }
                Ok(())
            }
            OpCode::Intrinsic => Err(InterpError::Unsupported(op.code)),
            code => {
                let out = op.output.ok_or(InterpError::MissingOutput(code))?;
                let a = self.input(op, 0)?;
                let in_size = op.inputs[0].size;
                let b = if op.inputs.len() > 1 { self.input(op, 1)? } else { 0 };
                let value =
                    eval(code, a, b, in_size, out.size).ok_or(InterpError::Unsupported(code))?;
                self.write(&out, value)
            }
        }
    }

    fn input(&self, op: &Op, i: usize) -> Result<u64, InterpError> {
        let vn = op.inputs.get(i).ok_or(InterpError::Arity {
            code: op.code,
            expected: i + 1,
            got: op.inputs.len(),
        })?;
        self.read(vn)
    }

    fn arity(&self, op: &Op, expected: usize) -> Result<(), InterpError> {
        if op.inputs.len() == expected {
            Ok(())
        } else {
            Err(InterpError::Arity { code: op.code, expected, got: op.inputs.len() })
        }
    }
}

fn le_bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(8) {
        value |= u64::from(*byte) << (i * 8);
    }
    value
}
