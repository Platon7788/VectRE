//! Интерпретатор VIR-Low.
//!
//! Не для продакшена. Он существует, чтобы оракул мог спросить «что делает
//! поднятая семантика» и сравнить ответ с настоящим процессором через remu64.
//! Позже он же достаётся деобфускации: константное свёртывание и детект
//! opaque-предикатов — это ровно «выполни кусок VIR на конкретных входах».

#![forbid(unsafe_code)]

mod eval;

use rustc_hash::FxHashMap;
use vect_ir::{FuncIr, Op, OpCode, Space, Varnode};

use eval::{divide, eval, mask};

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
    /// Делитель ноль или знаковое `MIN / -1`. Одна ошибка на оба случая:
    /// процессор поднимает на них одно и то же #DE, и оракулу важно лишь,
    /// что результата нет.
    #[error("division by zero or signed overflow")]
    DivideByZero,
    /// Исполнение не дошло до выхода за `fuel` операций. Ошибка, а не
    /// зависание: у `rep` со случайным счётчиком витков было бы до 2⁶⁴, и
    /// тест, формирующий счётчик, обязан это делать сам — топливо лишь
    /// страховка от того, что он забыл.
    #[error("ran out of fuel after {fuel} ops")]
    OutOfFuel { fuel: usize },
}

/// Чем закончилось исполнение [`Machine::run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Достигнут адрес выхода — переходом или концом операций.
    Exit,
    /// Взят переход на адрес, для которого в IR нет операций. Это и есть
    /// «ушёл наружу»: оракул сверяет этот адрес с RIP эмулятора.
    Left(u64),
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
    /// Временные — до шестнадцати байт, как и всё остальное: `mul` пишет
    /// `rdx:rax` одним значением, и где-то оно должно поместиться целиком.
    temps: FxHashMap<u64, u128>,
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

    /// Прочитать варнод шириной до восьми байт.
    ///
    /// Узкая обёртка над [`Machine::read_wide`]: для ширин ≤ 8 результат тот
    /// же, а вызывающих, которым шире восьми байт не нужно, — большинство, и
    /// заставлять их усекать `u128` самим значило бы рассыпать `as u64` по
    /// оракулу.
    pub fn read(&self, vn: &Varnode) -> Result<u64, InterpError> {
        self.read_wide(vn).map(|v| v as u64)
    }

    /// Прочитать варнод шириной до шестнадцати байт.
    pub fn read_wide(&self, vn: &Varnode) -> Result<u128, InterpError> {
        match vn.space {
            // Константа несёт значение в `offset`, и он `u64`: шире восьми
            // байт константы не бывает, а маска лишь подтверждает ширину.
            Space::Const => Ok(mask(u128::from(vn.offset), vn.size)),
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
                Ok(le_bytes_to_u128(bytes))
            }
            Space::Ram => {
                let mut value = 0u128;
                for i in 0..u64::from(vn.size) {
                    let at = vn
                        .offset
                        .checked_add(i)
                        .ok_or(InterpError::Unmapped { addr: vn.offset })?;
                    let byte = *self.ram.get(&at).ok_or(InterpError::Unmapped { addr: at })?;
                    // Байты за шестнадцатым проверяются на отображение, как
                    // все, но в значение не попадают: шире оно не бывает, а
                    // сдвиг на 128 и больше в Rust — паника.
                    if i < 16 {
                        value |= u128::from(byte) << (i * 8);
                    }
                }
                Ok(value)
            }
        }
    }

    /// Записать варнод шириной до восьми байт. Константа не записывается.
    pub fn write(&mut self, vn: &Varnode, value: u64) -> Result<(), InterpError> {
        self.write_wide(vn, u128::from(value))
    }

    /// Записать варнод шириной до шестнадцати байт. Константа не записывается.
    pub fn write_wide(&mut self, vn: &Varnode, value: u128) -> Result<(), InterpError> {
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
                // Байты за шестнадцатым получают ноль: значение шире не
                // бывает, а сдвиг на 128 и больше в Rust — паника.
                for (i, byte) in slot.iter_mut().enumerate() {
                    *byte = if i < 16 { (value >> (i * 8)) as u8 } else { 0 };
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
                    self.ram.insert(at, if i < 16 { (value >> (i * 8)) as u8 } else { 0 });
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
                let value = self.read_wide(&Varnode::ram(addr, out.size))?;
                self.write_wide(&out, value)
            }
            OpCode::Store => {
                self.arity(op, 2)?;
                let addr = self.input(op, 0)?;
                let value = self.input_wide(op, 1)?;
                let size = op.inputs[1].size;
                self.write_wide(&Varnode::ram(addr, size), value)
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
            OpCode::Intrinsic(_) => Err(InterpError::Unsupported(op.code)),
            // Деление — единственная арифметика, у которой есть исход «нет
            // значения». `eval` такого исхода не знает и знать не должен:
            // его `None` значит «опкод не вычисляется». Поэтому перехват
            // здесь, до общей ветки.
            OpCode::IntDiv | OpCode::IntRem | OpCode::IntSDiv | OpCode::IntSRem => {
                self.arity(op, 2)?;
                let out = op.output.ok_or(InterpError::MissingOutput(op.code))?;
                let size = op.inputs[0].size;
                let a = self.read_wide(&op.inputs[0])?;
                let b = self.read_wide(&op.inputs[1])?;
                let value = divide(op.code, a, b, size).ok_or(InterpError::DivideByZero)?;
                self.write_wide(&out, value)
            }
            code => {
                let out = op.output.ok_or(InterpError::MissingOutput(code))?;
                let a = self.input_wide(op, 0)?;
                let in_size = op.inputs[0].size;
                let (b, in1_size) = match op.inputs.get(1) {
                    Some(vn) => (self.read_wide(vn)?, vn.size),
                    None => (0, 0),
                };
                let value = eval(code, a, b, in_size, in1_size, out.size)
                    .ok_or(InterpError::Unsupported(code))?;
                self.write_wide(&out, value)
            }
        }
    }

    /// Вход как адрес или условие — то, что шире восьми байт не бывает.
    fn input(&self, op: &Op, i: usize) -> Result<u64, InterpError> {
        self.input_wide(op, i).map(|v| v as u64)
    }

    /// Вход как значение — до шестнадцати байт.
    fn input_wide(&self, op: &Op, i: usize) -> Result<u128, InterpError> {
        let vn = op.inputs.get(i).ok_or(InterpError::Arity {
            code: op.code,
            expected: i + 1,
            got: op.inputs.len(),
        })?;
        self.read_wide(vn)
    }

    fn arity(&self, op: &Op, expected: usize) -> Result<(), InterpError> {
        if op.inputs.len() == expected {
            Ok(())
        } else {
            Err(InterpError::Arity { code: op.code, expected, got: op.inputs.len() })
        }
    }
}

impl Machine {
    /// Исполнить `ir` с `entry` до `exit`, прыгая по взятым переходам.
    ///
    /// Операции в `ir` лежат в порядке адресов — так их кладёт лифтер, разбирая
    /// инструкции подряд, — и разбор промаха на этом порядке и держится.
    ///
    /// Инструкция без операций (тот же `nop`) собственного адреса не заводит:
    /// в карте «адрес → первая операция» её нет. Поэтому переход на адрес,
    /// которого в карте нет, разбирается так — цель `t`:
    /// * `t == exit` — выход;
    /// * `t` есть в карте — прыжок туда;
    /// * иначе первая операция с адресом `>= t` и `< exit` — исполнение с неё
    ///   (переход попал на `nop`, продолжаем со следующей настоящей операции);
    /// * такой операции нет, но `t` в пределах кода (не ниже первой операции и
    ///   не за `exit`) — это хвостовой `nop`, то есть выход;
    /// * `t > exit` или `t` ниже первой операции — уход наружу, `Left(t)`.
    ///
    /// `entry` разбирается так же, с одним отличием: если за ним операций уже
    /// нет, это не хвостовой `nop`, а вход мимо кода — `Left(entry)`. `fuel` —
    /// верхняя граница числа операций.
    pub fn run(
        &mut self,
        ir: &FuncIr,
        entry: u64,
        exit: u64,
        fuel: usize,
    ) -> Result<Stop, InterpError> {
        let mut first: FxHashMap<u64, usize> = FxHashMap::default();
        let mut ops: Vec<&Op> = Vec::new();
        let mut addrs: Vec<u64> = Vec::new();
        for (id, op) in ir.ops() {
            let addr = ir.addr_of(id);
            first.entry(addr).or_insert(id.index());
            ops.push(op);
            addrs.push(addr);
        }
        // Пустую сборку исполнять нечего. Единственный `nop` не даёт операций,
        // карта пуста, и «пройти сборку до конца» — это сразу выход.
        if ops.is_empty() {
            return Ok(Stop::Exit);
        }

        // Первая операция с адресом `>= addr`. Порядок адресов делает это
        // двоичным поиском; равные адреса (несколько операций одной инструкции)
        // ему не мешают.
        let next_at = |addr: u64| -> Option<usize> {
            let idx = addrs.partition_point(|&a| a < addr);
            (idx < ops.len()).then_some(idx)
        };

        let mut pc = if let Some(&at) = first.get(&entry) {
            at
        } else if entry == exit {
            return Ok(Stop::Exit);
        } else {
            // Вход не на операцию: если дальше операции есть — это ведущий
            // `nop`, начинаем с первой из них; если нет — вход мимо кода.
            match next_at(entry) {
                Some(at) => at,
                None => return Ok(Stop::Left(entry)),
            }
        };
        let mut spent = 0usize;
        loop {
            if spent == fuel {
                return Err(InterpError::OutOfFuel { fuel });
            }
            spent += 1;
            self.next = None;
            self.step_op(ops[pc])?;
            match self.next.take() {
                Some(target) if target == exit => return Ok(Stop::Exit),
                Some(target) => {
                    if let Some(&at) = first.get(&target) {
                        pc = at;
                    } else if target > exit || target < addrs[0] {
                        return Ok(Stop::Left(target));
                    } else {
                        // Цель в пределах кода, но не на операции: продолжаем со
                        // следующей операции до `exit`, а если её нет — это
                        // хвостовой `nop`, то есть выход.
                        match next_at(target) {
                            Some(at) if addrs[at] < exit => pc = at,
                            _ => return Ok(Stop::Exit),
                        }
                    }
                }
                None => {
                    pc += 1;
                    if pc == ops.len() {
                        return Ok(Stop::Exit);
                    }
                }
            }
        }
    }
}

fn le_bytes_to_u128(bytes: &[u8]) -> u128 {
    let mut value = 0u128;
    for (i, byte) in bytes.iter().enumerate().take(16) {
        value |= u128::from(*byte) << (i * 8);
    }
    value
}
