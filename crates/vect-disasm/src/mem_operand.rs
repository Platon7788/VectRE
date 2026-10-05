//! Явный операнд памяти инструкции (LST-2): база, индекс, смещение и что
//! инструкция с ним делает — читает, пишет или берёт только адрес (`lea`).
//!
//! Листинг называет по нему слоты кадра (`[ebp+arg_4]`): какое из обращений
//! к стеку операции SSA — операнд, а какое — неявное (`push`, `call`),
//! решает доступ операнда, а не текст.

use iced_x86::{
    Decoder, DecoderOptions, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};

use crate::Disassembler;

/// База операнда памяти: указатель стека, указатель кадра, другой регистр
/// или её нет (`[disp]`, `[rip+disp]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemBase {
    /// `esp` / `rsp` / `sp`.
    Sp,
    /// `ebp` / `rbp` / `bp`.
    Fp,
    Other,
    None,
}

/// Что инструкция делает с памятью по операнду.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemAccess {
    Read,
    Write,
    ReadWrite,
    /// Память не трогается — берётся адрес (`lea`, `prefetch` без доступа).
    Address,
}

impl MemAccess {
    /// Запись (в том числе чтение-запись: `add [g], 1`).
    pub fn writes(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

/// Явный операнд памяти (у x86 он у инструкции один).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemOperand {
    pub base: MemBase,
    /// Есть индексный регистр (`[esp+eax*4+8]`).
    pub indexed: bool,
    /// Смещение со знаком — по ширине адреса (`[ebp-8]` — `-8`, а не
    /// `0xFFFF_FFF8`).
    pub disp: i64,
    pub access: MemAccess,
    /// Ширина доступа в байтах; `0` — не определена (`lea`, `fxsave`).
    pub size: u16,
    /// LST-4: `lea` в указатель кадра или стека (`lea rbp,[rsp-27h]`,
    /// `lea esp,[ebp-0Ch]`) — установка или снятие кадра, а не адрес
    /// переменной: имени кадра операнд не получает.
    pub frame_setup: bool,
}

impl Disassembler {
    /// Явный операнд памяти инструкции в начале `bytes`; `None` — его нет
    /// или байты не инструкция. Неявные обращения (`push` кладёт в `[esp-4]`,
    /// `call` — адрес возврата, строковые — `[esi]`/`[edi]`) сюда не входят.
    pub fn mem_operand(&self, bytes: &[u8], addr: u64) -> Option<MemOperand> {
        let mut decoder = Decoder::with_ip(self.bits(), bytes, addr, DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid() {
            return None;
        }
        let i = (0..insn.op_count()).find(|&i| insn.op_kind(i) == OpKind::Memory)?;
        let mut factory = InstructionInfoFactory::new();
        let info = factory.info(&insn);
        let access = match info.op_access(i) {
            OpAccess::Read | OpAccess::CondRead => MemAccess::Read,
            OpAccess::Write | OpAccess::CondWrite => MemAccess::Write,
            OpAccess::ReadWrite | OpAccess::ReadCondWrite => MemAccess::ReadWrite,
            _ => MemAccess::Address,
        };
        let reg = insn.memory_base();
        let base = match reg {
            Register::None | Register::RIP | Register::EIP => MemBase::None,
            Register::ESP | Register::RSP | Register::SP => MemBase::Sp,
            Register::EBP | Register::RBP | Register::BP => MemBase::Fp,
            _ => MemBase::Other,
        };
        let raw = insn.memory_displacement64();
        // Ширина адреса — по базе: `[ebp-8]` в 64-битном режиме (префикс
        // `67`) — тоже 32 бита.
        let disp = match reg.size() {
            2 => i64::from(raw as u16 as i16),
            4 => i64::from(raw as u32 as i32),
            _ => raw as i64,
        };
        Some(MemOperand {
            base,
            indexed: insn.memory_index() != Register::None,
            disp,
            access,
            size: u16::try_from(insn.memory_size().size()).unwrap_or(0),
            frame_setup: insn.mnemonic() == Mnemonic::Lea
                && matches!(
                    insn.op0_register().full_register(),
                    Register::RSP | Register::RBP | Register::ESP | Register::EBP
                ),
        })
    }
}
