//! Почему прогон остановился — так, чтобы было видно, что поменять в
//! следующем прогоне.
//!
//! Главный случай — обращение по метке незаданного значения. rdex кладёт в
//! каждый регистр и каждое стековое слово, которые вызывающий не задал,
//! узнаваемое значение — `plain_sentinel(n)` слота `n`: GPR — слоты
//! `0..STACK_SLOT_BASE`, слова стека за аргументами — от `STACK_SLOT_BASE`,
//! слоты аргументов — от `ARG_SLOT_BASE`, домашние слова x64 — от
//! `HOME_SLOT_BASE`. Адрес вида `0x5EEDnn??` — это метка слота `nn` плюс
//! смещение. Чей это слот, говорит регистр, который держит метку в момент
//! остановки; без такого регистра слот выводится из самого адреса, и
//! вывод помечен как вероятный.
//!
//! Смещение метки (`sentinel_base`) rdex сдвигает, только если её диапазон
//! занят отображённой памятью (прогон в процессе дампа); сдвиг приходит в
//! `RunStats::sentinel_base` ([`Registers::sentinel_base`]), и метка
//! читается после его вычета.

use rdex::facts::{ARG_SLOT_BASE, HOME_SLOT_BASE, STACK_SLOT_BASE, plain_sentinel};

use super::{Registers, Stop};
use crate::emulate::Convention;
use crate::emulate::budget::LimitResource;

/// Насколько далеко за меткой регистра адрес ещё считается «через этот
/// регистр» — вперёд (поле структуры) и назад (`[ecx-8]`).
const VIA_REACH: i64 = 0x1_0000;
const NEGATIVE_REACH: i64 = 0x1000;
/// Ниже — обращение по нулевому указателю (первые 64 КиБ не отображаются).
const NULL_PAGE_END: u64 = 0x1_0000;
/// Номер регистра указателя стека: его метки нет.
const SP: usize = 4;

/// Чей слот носит метка.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// Регистр общего назначения: 0 — `rax`, 1 — `rcx`, …
    Register(u8),
    /// Слово стека за переданными аргументами, от нуля.
    StackWord(u8),
    /// Слот аргумента, оставленного меткой.
    Argument(u8),
    /// Домашнее слово x64 (теневая область регистровых аргументов).
    Home(u8),
}

impl Slot {
    fn of(n: u8) -> Self {
        if n < STACK_SLOT_BASE {
            Self::Register(n)
        } else if n < ARG_SLOT_BASE {
            Self::StackWord(n - STACK_SLOT_BASE)
        } else if n < HOME_SLOT_BASE {
            Self::Argument(n - ARG_SLOT_BASE)
        } else {
            Self::Home(n - HOME_SLOT_BASE)
        }
    }

    /// Стабильное имя для строк отчёта: `ecx`, `stack_word_1`, …
    pub fn name(self, bits: u32) -> String {
        match self {
            Self::Register(r) => super::gpr_name(bits, r).to_owned(),
            Self::StackWord(k) => format!("stack_word_{k}"),
            Self::Argument(j) => format!("argument_slot_{j}"),
            Self::Home(h) => format!("home_{h}"),
        }
    }
}

/// Что вызвало остановку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// Обращение по метке незаданного значения.
    Unset {
        address: u64,
        /// `read`, `write` или `fetch`.
        access: &'static str,
        slot: Slot,
        /// Адрес минус метка слота.
        offset: i64,
        /// Регистр, через который пришёл адрес (держит метку или метку со
        /// сдвигом в момент остановки).
        via: Option<u8>,
        /// Аргумент вызова (с единицы), которому соответствует слот.
        argument: Option<u16>,
        /// Регистр держит ровно метку своего слота: слот — факт, а не вывод
        /// из адреса.
        certain: bool,
    },
    /// Обращение в первые 64 КиБ: нулевой указатель со смещением.
    NullPointer { address: u64, access: &'static str },
    /// Адрес вне образа и не метка: другой модуль или данные процесса,
    /// которых в этом прогоне нет.
    OutsideImage { address: u64, access: &'static str },
    /// Прогон в процессе дампа: адрес не метка и не нулевой указатель, а
    /// памяти по нему дамп не сохранил.
    NotCaptured { address: u64, access: &'static str },
    /// Одно исключение снова и снова уходило одному обработчику, и тот
    /// возвращал исполнение в ту же инструкцию.
    HandlerLoop { code: u32, fault: u64, handler: u64, repeats: u32 },
    /// Кончился лимит инструкций.
    Steps { limit: u64 },
    /// Кончилось время.
    Wall { limit_ms: u64 },
    /// Исключение, которое ни один обработчик не взял.
    Exception { code: u32, name: Option<&'static str> },
    /// Указатель стека ушёл за выданный стек.
    Stack { entry_sp: u64, requested: u64 },
}

impl Cause {
    /// Стабильное имя причины для строк отчёта.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unset { .. } => "unset_value",
            Self::NullPointer { .. } => "null_pointer",
            Self::OutsideImage { .. } => "outside_image",
            Self::NotCaptured { .. } => "not_captured",
            Self::HandlerLoop { .. } => "handler_loop",
            Self::Steps { .. } => "step_limit",
            Self::Wall { .. } => "wall_limit",
            Self::Exception { .. } => "exception",
            Self::Stack { .. } => "stack_out_of_range",
        }
    }

    /// Одна фраза по-английски — для агента и CLI; GUI строит свою из полей.
    pub fn summary(&self, bits: u32) -> String {
        match self {
            Self::Unset { address, access, slot, offset, via, argument, certain } => {
                let what = match (slot, argument) {
                    (_, Some(n)) => format!("argument {n} ({})", slot.name(bits)),
                    _ => slot.name(bits),
                };
                let sign = if *offset < 0 { "-" } else { "+" };
                let mut t = format!(
                    "{access} at {address:#x} = unset {what} {sign}{:#x}",
                    offset.unsigned_abs()
                );
                match via {
                    Some(r) if *certain => {
                        t.push_str(&format!(
                            "; {} still holds its unset marker",
                            super::gpr_name(bits, *r)
                        ));
                    }
                    Some(r) => {
                        t.push_str(&format!("; reached through {}", super::gpr_name(bits, *r)));
                    }
                    None => t.push_str("; slot inferred from the address"),
                }
                t
            }
            Self::NullPointer { address, access } => {
                format!("{access} at {address:#x}: a null pointer plus an offset")
            }
            Self::OutsideImage { address, access } => format!(
                "{access} at {address:#x}: outside the image and not an unset marker; another module or process data, not present in this run"
            ),
            Self::NotCaptured { address, access } => format!(
                "{access} at {address:#x}: memory the dump did not capture, and not an unset marker"
            ),
            Self::HandlerLoop { code, fault, handler, repeats } => format!(
                "exception {code:#010x} at {fault:#x} went to the handler at {handler:#x} {repeats} times in a row, and the handler resumed into the same instruction"
            ),
            Self::Steps { limit } => format!("the instruction limit of {limit} ran out"),
            Self::Wall { limit_ms } => format!("the wall-time limit of {limit_ms} ms ran out"),
            Self::Exception { code, name } => match name {
                Some(name) => format!("unhandled exception {name} ({code:#010x})"),
                None => format!("unhandled exception {code:#010x}"),
            },
            Self::Stack { entry_sp, requested } => format!(
                "the stack pointer went to {requested:#x}, off the stack given at {entry_sp:#x}: check the convention and the argument count"
            ),
        }
    }
}

/// Что поменять в следующем прогоне.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hint {
    /// Похоже на метод класса: соглашение `thiscall`, первый аргумент —
    /// объект (`this` в ECX).
    Thiscall,
    /// Передать аргумент `n` (с единицы); он используется как указатель.
    PassPointer { n: u16 },
    /// Значение ждут в регистре, который не несёт аргументов этого
    /// соглашения: нестандартный вход.
    RegisterInput { register: u8 },
    /// Поднять лимит инструкций.
    RaiseSteps { to: u64 },
    /// Поднять лимит времени.
    RaiseWall { to_ms: u64 },
    /// Нужен запуск в адресном пространстве процесса (соседние модули).
    ProcessContext,
    /// Сверить соглашение о вызове и число аргументов.
    CheckConvention,
}

impl Hint {
    /// Стабильная запись для строк отчёта.
    pub fn code(self) -> String {
        match self {
            Self::Thiscall => "abi=thiscall".to_owned(),
            Self::PassPointer { n } => format!("pass_pointer_argument={n}"),
            Self::RegisterInput { register } => format!("register_input={register}"),
            Self::RaiseSteps { to } => format!("raise_steps={to}"),
            Self::RaiseWall { to_ms } => format!("raise_wall_ms={to_ms}"),
            Self::ProcessContext => "process_context".to_owned(),
            Self::CheckConvention => "check_convention".to_owned(),
        }
    }
}

/// Диагноз остановки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnosis {
    pub cause: Cause,
    pub hints: Vec<Hint>,
}

/// Что известно о вызове и образе.
#[derive(Debug, Clone, Copy)]
pub struct CallShape {
    /// 32 или 64.
    pub bits: u32,
    pub abi: Convention,
    /// Переданных аргументов (каждый — одно слово).
    pub args: usize,
    /// Образ: база и размер.
    pub image: (u64, u64),
    /// Где шёл прогон: один PE или процесс дампа.
    pub space: Space,
}

/// Адресное пространство прогона.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Space {
    /// Один PE: другие модули и данные процесса в прогоне не отображены.
    Image,
    /// Процесс дампа: его модули, кучи и TEB нити; чего нет — того дамп
    /// не сохранил.
    Process,
}

impl CallShape {
    /// Аргументов в регистрах у соглашения.
    fn register_args(self) -> usize {
        match self.abi {
            Convention::Win64 => 4,
            Convention::Fastcall => 2,
            Convention::Thiscall => 1,
            Convention::Cdecl | Convention::Stdcall => 0,
        }
    }

    /// Номер аргумента (с единицы), который соглашение кладёт в слот.
    fn argument_of(self, slot: Slot) -> Option<u16> {
        let n = match slot {
            Slot::Register(r) => match (self.abi, r) {
                (Convention::Win64, 1) | (Convention::Fastcall | Convention::Thiscall, 1) => 1,
                (Convention::Win64, 2) | (Convention::Fastcall, 2) => 2,
                (Convention::Win64, 8) => 3,
                (Convention::Win64, 9) => 4,
                _ => return None,
            },
            Slot::StackWord(k) => self.args.max(self.register_args()) + 1 + usize::from(k),
            Slot::Argument(j) => usize::from(j) + 1,
            Slot::Home(h) => usize::from(h) + 1,
        };
        u16::try_from(n).ok()
    }

    fn in_image(self, address: u64) -> bool {
        let (base, size) = self.image;
        address.checked_sub(base).is_some_and(|rva| rva < size)
    }
}

/// Слот метки `value` и сдвиг от неё; `None` — значение не метка. `base` —
/// сдвиг меток прогона ([`Registers::sentinel_base`]).
fn sentinel(value: u64, bits: u32, base: u64) -> Option<(u8, u64)> {
    let mask = if bits == 64 { u64::MAX } else { u64::from(u32::MAX) };
    if value & !mask != 0 {
        return None;
    }
    let value = value.checked_sub(base)?;
    let n = u8::try_from((value & 0xFFFF) >> 8).ok()?;
    let mark = plain_sentinel(n) & mask;
    value.checked_sub(mark).filter(|d| *d < 0x100).map(|d| (n, d))
}

/// Чья метка лежит в `value` и насколько дальше неё; `None` — не метка.
/// `base` — сдвиг меток прогона ([`Registers::sentinel_base`]).
pub fn marker(value: u64, bits: u32, base: u64) -> Option<(Slot, u64)> {
    sentinel(value, bits, base).map(|(n, d)| (Slot::of(n), d))
}

/// Диагноз остановки `stop` при регистрах `registers` в момент остановки.
///
/// `first_fault` — the first guest exception a handler was run for (code,
/// faulting address). When the stop itself says nothing (an engine stop
/// after handlers looped), an access violation that started outside the
/// image is the cause: the function called into another module, and its
/// own SEH handler only hid that.
pub fn diagnose(
    stop: &Stop,
    registers: &Registers,
    shape: CallShape,
    first_fault: Option<(u32, u64)>,
) -> Option<Diagnosis> {
    let (cause, hints) = match stop {
        Stop::UnmappedAccess { address, kind, .. } => access(*address, kind, registers, shape),
        Stop::InstructionLimit { steps } => {
            let hints = raise_steps(*steps).into_iter().collect();
            (Cause::Steps { limit: *steps }, hints)
        }
        Stop::Budget { resource, limit, .. } => match resource {
            rdex::facts::BudgetResource::Instructions => {
                (Cause::Steps { limit: *limit }, raise_steps(*limit).into_iter().collect())
            }
            rdex::facts::BudgetResource::WallTime => {
                let ceiling = LimitResource::WallMs.ceiling();
                let to_ms = limit.saturating_mul(10).min(ceiling);
                let hints = (to_ms > *limit).then_some(Hint::RaiseWall { to_ms });
                (Cause::Wall { limit_ms: *limit }, hints.into_iter().collect())
            }
            _ => return None,
        },
        Stop::GuestException { code, .. } => {
            (Cause::Exception { code: *code, name: crate::exception_name(*code) }, Vec::new())
        }
        Stop::StackOutOfRange { entry_sp, requested, .. } => (
            Cause::Stack { entry_sp: *entry_sp, requested: *requested },
            vec![Hint::CheckConvention],
        ),
        Stop::HandlerLoop { code, fault, handler, repeats } => {
            match outside_fetch(shape, Some((*code, *fault))) {
                Some(found) => found,
                None => (
                    Cause::HandlerLoop {
                        code: *code,
                        fault: *fault,
                        handler: *handler,
                        repeats: *repeats,
                    },
                    Vec::new(),
                ),
            }
        }
        _ => outside_fetch(shape, first_fault)?,
    };
    Some(Diagnosis { cause, hints })
}

/// `STATUS_ACCESS_VIOLATION`.
const ACCESS_VIOLATION: u32 = 0xC000_0005;

/// Прогон одного PE, где исключение `fault` (код, адрес инструкции) —
/// нарушение доступа при выборке вне образа: функция ушла в другой модуль,
/// и обработчики SEH это только скрыли. В процессе дампа соседние модули
/// есть, и такого вывода нет.
fn outside_fetch(shape: CallShape, fault: Option<(u32, u64)>) -> Option<(Cause, Vec<Hint>)> {
    match fault {
        Some((ACCESS_VIOLATION, address))
            if shape.space == Space::Image && !shape.in_image(address) =>
        {
            Some((Cause::OutsideImage { address, access: "fetch" }, vec![Hint::ProcessContext]))
        }
        _ => None,
    }
}

fn raise_steps(limit: u64) -> Option<Hint> {
    let ceiling = LimitResource::Instructions.ceiling();
    let to = limit.saturating_mul(10).min(ceiling);
    (to > limit).then_some(Hint::RaiseSteps { to })
}

fn access(
    address: u64,
    kind: &'static str,
    registers: &Registers,
    shape: CallShape,
) -> (Cause, Vec<Hint>) {
    if let Some(cause) = unset(address, kind, registers, shape) {
        let hints = unset_hints(&cause, shape);
        return (cause, hints);
    }
    if address < NULL_PAGE_END {
        return (Cause::NullPointer { address, access: kind }, Vec::new());
    }
    if shape.space == Space::Process {
        return (Cause::NotCaptured { address, access: kind }, Vec::new());
    }
    if !shape.in_image(address) {
        return (Cause::OutsideImage { address, access: kind }, vec![Hint::ProcessContext]);
    }
    // Внутри образа, но не отображено: диагноза сверх остановки нет.
    (Cause::OutsideImage { address, access: kind }, Vec::new())
}

/// Обращение по метке: сначала через регистр, который держит метку (или
/// метку со сдвигом), иначе — по самому адресу.
fn unset(
    address: u64,
    kind: &'static str,
    registers: &Registers,
    shape: CallShape,
) -> Option<Cause> {
    let bits = shape.bits;
    let base = registers.sentinel_base;
    // (регистр, слот, сдвиг значения регистра от метки, цена)
    let mut best: Option<(u8, u8, u64, u64)> = None;
    for (i, &value) in registers.gpr.iter().enumerate() {
        let Ok(i) = u8::try_from(i) else { break };
        if usize::from(i) == SP {
            continue;
        }
        let Some((n, d)) = sentinel(value, bits, base) else { continue };
        let distance = signed(address.wrapping_sub(value), bits);
        if !(-NEGATIVE_REACH..VIA_REACH).contains(&distance) {
            continue;
        }
        // Поля структур лежат за указателем; назад (`[ecx-8]`) — редко и
        // близко: шаг назад стоит как восемь вперёд.
        let cost =
            if distance >= 0 { distance.unsigned_abs() } else { distance.unsigned_abs() * 8 };
        let candidate = (i, n, d, cost);
        // Дешевле — лучше; при равной цене — регистр со своей меткой.
        let rank = |c: &(u8, u8, u64, u64)| (std::cmp::Reverse(c.3), c.0 == c.1 && c.2 == 0);
        if best.as_ref().is_none_or(|b| rank(&candidate) > rank(b)) {
            best = Some(candidate);
        }
    }
    let (n, via, certain) = match best {
        Some((i, n, d, _)) => (n, Some(i), i == n && d == 0),
        None => (sentinel(address, bits, base)?.0, None, false),
    };
    let offset = signed(address.wrapping_sub(plain_sentinel(n).wrapping_add(base)), bits);
    let slot = Slot::of(n);
    Some(Cause::Unset {
        address,
        access: kind,
        slot,
        offset,
        via,
        argument: shape.argument_of(slot),
        certain,
    })
}

/// Разность адресов как знаковое число разрядности `bits`.
fn signed(diff: u64, bits: u32) -> i64 {
    if bits == 64 { diff as i64 } else { i64::from(diff as u32 as i32) }
}

fn unset_hints(cause: &Cause, shape: CallShape) -> Vec<Hint> {
    let Cause::Unset { slot, argument, .. } = *cause else { return Vec::new() };
    let mut hints = Vec::new();
    let ecx = Slot::Register(1);
    if shape.bits == 32
        && slot == ecx
        && matches!(shape.abi, Convention::Cdecl | Convention::Stdcall)
    {
        hints.push(Hint::Thiscall);
    }
    match (slot, argument) {
        (_, Some(n)) => hints.push(Hint::PassPointer { n }),
        (Slot::Register(register), None) if !hints.contains(&Hint::Thiscall) => {
            hints.push(Hint::RegisterInput { register });
        }
        _ => {}
    }
    hints
}

#[cfg(test)]
mod tests;
