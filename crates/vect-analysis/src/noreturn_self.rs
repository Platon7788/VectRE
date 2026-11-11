//! `TerminateProcess` своего процесса — вызов, который не возвращается.
//!
//! `TerminateProcess` (и `NtTerminateProcess`/`ZwTerminateProcess`) в
//! [`crate::is_noreturn_import`] нет: завершение *чужого* процесса
//! возвращается. Но с дескриптором своего процесса — результатом
//! `GetCurrentProcess()` или псевдодескриптором `-1` — он не возвращается
//! никогда, и на этом стоит обработчик сбоя `/GS` во всех образах MSVC:
//! `__raise_securityfailure` кончается `TerminateProcess(GetCurrentProcess(),
//! STATUS_STACK_BUFFER_OVERRUN)`, а `__report_gsfailure`,
//! `__report_securityfailure`, `__report_rangecheckfailure` зовут его
//! последним. Без этого факта за ними стоял «достижимый» `ret`: CFG
//! вызывающих проваливался за вызов, а вывод снятий стека
//! (`purge_infer`) доказывал снятие из баланса этого мёртвого `ret` —
//! ложно (оракул `purge_infer_gate`: все неверные доказанные снятия на
//! System32, mshtml и Engine.dll были отсюда).
//!
//! **Распознавание — по окну инструкций блока перед вызовом**, ближайшие
//! первыми. Дескриптор — первый аргумент: x86 — последний `push` перед
//! вызовом, x64 — `rcx`.
//!
//! - x86: `push eax` сразу за `call [GetCurrentProcess]` (между ними —
//!   только `push imm`: код выхода кладётся до дескриптора), или `push -1`.
//! - x64: `mov rcx, rax` за `call [GetCurrentProcess]`, или `or rcx, -1` /
//!   `mov rcx, -1`; между ними и вызовом — только то, что `rcx` и `rax` не
//!   трогает: `mov edx, imm32`, `mov r8d, imm32`, эпилог хвостового `jmp`
//!   (`add rsp, imm`, `pop` сохранённого регистра).
//!
//! **Чужие байты — последними.** Окно — байты блока самой функции; байты
//! цели вызова (переходник `jmp [slot]`) читаются, только когда дескриптор
//! уже доказан своим, — иначе CFG каждой функции зависел бы от страниц всех
//! её вызываемых, и патч одного байта пересчитывал бы CFG всех вызывающих
//! (`patch_test`). Вызов `GetCurrentProcess` узнаётся по ячейке или
//! экспорту образа, без переходников: kernelbase экспортирует его сам.
//!
//! Всё прочее — «возвращается», как прежде: пропуск безопасен, ложный
//! `noreturn` выбросил бы код у всех вызывающих. Сравнение — по точным
//! байтам каждой инструкции окна (длина из декодера), не поиском по сырым
//! байтам: середина чужой инструкции совпасть не может.

use vect_disasm::{Flow, Insn};

use crate::CodeSource;
use crate::noreturn::slot_of;

/// Импорты, завершающие процесс по дескриптору.
const TERMINATE_IMPORTS: &[&str] =
    &["NtTerminateProcess", "TerminateProcess", "ZwTerminateProcess"];

/// Импорт `name` завершает процесс по дескриптору (не возвращается, если
/// это свой процесс).
pub fn is_terminate_import(name: &str) -> bool {
    TERMINATE_IMPORTS.binary_search(&name).is_ok()
}

/// Импорт `name` возвращает дескриптор своего процесса.
pub fn is_current_process_import(name: &str) -> bool {
    name == "GetCurrentProcess"
}

/// По чему распознаётся завершение своего процесса. Цель вызова — ячейка
/// IAT (`call [slot]`), функция образа с тем же именем экспорта (kernelbase
/// и ntdll экспортируют их сами: `push -1; call NtTerminateProcess`) или
/// переходник `jmp [slot]` (kernelbase: `call` в `jmp [NtTerminateProcess]`).
/// Срезы — по возрастанию.
#[derive(Clone, Copy)]
pub struct SelfTerminate<'a> {
    /// Ячейки [`is_terminate_import`].
    pub terminate: &'a [u64],
    /// Ячейки [`is_current_process_import`].
    pub current_process: &'a [u64],
    /// Начала экспортов образа с именем [`is_terminate_import`].
    pub terminate_entries: &'a [u64],
    /// Начала экспортов образа с именем [`is_current_process_import`].
    pub current_entries: &'a [u64],
    /// Байты инструкций окна.
    pub code: &'a dyn CodeSource,
    /// Разрядность образа.
    pub bits: u32,
}

impl std::fmt::Debug for SelfTerminate<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfTerminate")
            .field("terminate", &self.terminate)
            .field("current_process", &self.current_process)
            .field("terminate_entries", &self.terminate_entries)
            .field("current_entries", &self.current_entries)
            .field("bits", &self.bits)
            .finish_non_exhaustive()
    }
}

/// Что ищется в окне, двигаясь назад от вызова.
enum Want {
    /// Запись дескриптора: `push eax` / `mov rcx, rax` / псевдодескриптор.
    Handle,
    /// `call [GetCurrentProcess]`, чей `eax`/`rax` стал дескриптором.
    Current,
}

impl SelfTerminate<'_> {
    /// `insn` — `call`/`jmp [TerminateProcess]` с дескриптором своего
    /// процесса; `before` — инструкции того же блока перед ней, ближайшая
    /// первой.
    pub fn ends_process(&self, insn: &Insn, before: &mut dyn Iterator<Item = Insn>) -> bool {
        // Без чтения чужих байт: ячейка, экспорт или «может быть
        // переходником» (прямой вызов) — переходник проверяется в конце.
        let maybe = match insn.flow {
            Flow::IndirectCall | Flow::IndirectJump => {
                slot_of(insn).is_some_and(|s| has(self.terminate, s))
            }
            Flow::Call => insn.target.is_some(),
            _ => false,
        };
        if !maybe || !self.own_handle(before) {
            return false;
        }
        self.calls_into(insn, self.terminate, self.terminate_entries)
    }

    /// Первый аргумент вызова — дескриптор своего процесса: по окну блока
    /// `before`, ближайшая инструкция первой.
    fn own_handle(&self, before: &mut dyn Iterator<Item = Insn>) -> bool {
        let x64 = self.bits == 64;
        let mut want = Want::Handle;
        for prev in before.take(8) {
            let Some(b) = self.code.bytes_at(prev.addr, usize::from(prev.len)) else {
                return false;
            };
            let b: &[u8] = &b;
            match want {
                Want::Handle => {
                    if pseudo_handle(b, x64) {
                        return true;
                    }
                    if handle_from_result(b, x64) {
                        want = Want::Current;
                    } else if !keeps_handle(b, x64) {
                        return false;
                    }
                }
                Want::Current => {
                    let current = match prev.flow {
                        Flow::IndirectCall => {
                            slot_of(&prev).is_some_and(|s| has(self.current_process, s))
                        }
                        Flow::Call => prev.target.is_some_and(|t| has(self.current_entries, t)),
                        _ => false,
                    };
                    if current {
                        return true;
                    }
                    if !keeps_result(b, x64) {
                        return false;
                    }
                }
            }
        }
        false
    }

    /// `insn` — вызов (или хвостовой `jmp`) в одну из `slots` или
    /// `entries`, прямо или через переходник `jmp [slot]`.
    fn calls_into(&self, insn: &Insn, slots: &[u64], entries: &[u64]) -> bool {
        match insn.flow {
            Flow::IndirectCall | Flow::IndirectJump => slot_of(insn).is_some_and(|s| has(slots, s)),
            Flow::Call => insn.target.is_some_and(|t| {
                has(entries, t) || self.thunk_slot(t).is_some_and(|s| has(slots, s))
            }),
            _ => false,
        }
    }

    /// Ячейка переходника `jmp [slot]` в `at`: x86 `FF 25 abs32`, x64
    /// `FF 25 rel32` от конца инструкции.
    fn thunk_slot(&self, at: u64) -> Option<u64> {
        let b = self.code.bytes_at(at, 6)?;
        let [0xFF, 0x25, d @ ..] = &*b else { return None };
        let d = u32::from_le_bytes(d.try_into().ok()?);
        Some(if self.bits == 64 {
            at.wrapping_add(6).wrapping_add_signed(i64::from(d as i32))
        } else {
            u64::from(d)
        })
    }
}

/// `a` в возрастающем срезе `v`.
fn has(v: &[u64], a: u64) -> bool {
    v.binary_search(&a).is_ok()
}

/// `push -1` (x86) / `or rcx, -1`, `mov rcx, -1` (x64).
fn pseudo_handle(b: &[u8], x64: bool) -> bool {
    if x64 {
        matches!(b, [0x48, 0x83, 0xC9, 0xFF] | [0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF])
    } else {
        matches!(b, [0x6A, 0xFF] | [0x68, 0xFF, 0xFF, 0xFF, 0xFF])
    }
}

/// `push eax` (x86) / `mov rcx, rax` (x64, обе кодировки).
fn handle_from_result(b: &[u8], x64: bool) -> bool {
    if x64 { matches!(b, [0x48, 0x8B, 0xC8] | [0x48, 0x89, 0xC1]) } else { b == [0x50] }
}

/// Между записью дескриптора и вызовом: x64 — то, что `rcx` не трогает и
/// стек аргументов не двигает в обход (`mov edx, imm32`, `mov r8d, imm32`,
/// эпилог хвостового `jmp`); x86 — ничего: дескриптор — последний `push`.
fn keeps_handle(b: &[u8], x64: bool) -> bool {
    x64 && (imm_to_arg(b) || epilogue(b))
}

/// Между `call [GetCurrentProcess]` и записью дескриптора: x86 — `push imm`
/// (код выхода кладётся раньше дескриптора); x64 — `mov edx/r8d, imm32`.
fn keeps_result(b: &[u8], x64: bool) -> bool {
    if x64 { imm_to_arg(b) } else { matches!(b, [0x6A, _] | [0x68, _, _, _, _]) }
}

/// `mov edx, imm32` / `mov r8d, imm32` — второй и третий аргументы x64.
fn imm_to_arg(b: &[u8]) -> bool {
    matches!(b, [0xBA, _, _, _, _] | [0x41, 0xB8, _, _, _, _])
}

/// Эпилог перед хвостовым `jmp`: `add rsp, imm8/imm32`, `pop` сохранённого
/// (`rbx`, `rbp`, `rsi`, `rdi`, `r12`–`r15`).
fn epilogue(b: &[u8]) -> bool {
    matches!(
        b,
        [0x48, 0x83, 0xC4, _]
            | [0x48, 0x81, 0xC4, _, _, _, _]
            | [0x5B | 0x5D | 0x5E | 0x5F]
            | [0x41, 0x5C..=0x5F]
    )
}
