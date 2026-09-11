//! Строковые: `stos`, `movs`, `lods`, `scas`, `cmps` в ширинах b/w/d/q.
//!
//! Шаг — `±w` по DF, выбранный арифметикой, а не ветвлением: IR внутри
//! одного витка не ветвится.
//!
//! `rep`-формы — цикл, выраженный переходами по адресам: проверка счётчика,
//! один виток, декремент, для `repe`/`repne` — проверка `ZF`, и переход на
//! саму инструкцию. RIP процессора стоит на `rep movsb`, пока `rcx` не
//! обнулится, — IR говорит то же самое, и CFG видит блок с ребром на себя
//! (`vect-disasm` даёт таким инструкциям `CondJump` в себя).
//!
//! У строковых нет операнда `OpKind::Memory`: адреса неявные, и декодер
//! называет их видами `MemorySegRSI`/`MemoryESRDI` и их 32- и 16-битными
//! родственниками. Поэтому `effective_address` здесь не при чём — адрес это
//! сам регистр, а ширина адреса читается из вида операнда.

use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use vect_ir::{Op, OpCode, Varnode};

use super::alu::{alu_result_flags, aux_flag};
use super::operand::{Emitter, write_register};
use super::regfile::{CF, DF, OF, ZF};
use crate::LiftError;

/// Что инструкция делает с `[si]` и `[di]`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `[di] = acc`.
    Stos,
    /// `[di] = [si]`.
    Movs,
    /// `acc = [si]`.
    Lods,
    /// Флаги `acc − [di]`.
    Scas,
    /// Флаги `[si] − [di]`.
    Cmps,
}

impl Kind {
    fn reads_si(self) -> bool {
        matches!(self, Kind::Movs | Kind::Lods | Kind::Cmps)
    }

    fn uses_di(self) -> bool {
        self != Kind::Lods
    }
}

/// Род и ширина по мнемонике; `None` — не строковая.
fn classify(m: Mnemonic) -> Option<(Kind, u16)> {
    use Mnemonic as M;
    Some(match m {
        M::Stosb => (Kind::Stos, 1),
        M::Stosw => (Kind::Stos, 2),
        M::Stosd => (Kind::Stos, 4),
        M::Stosq => (Kind::Stos, 8),
        M::Movsb => (Kind::Movs, 1),
        M::Movsw => (Kind::Movs, 2),
        M::Movsd => (Kind::Movs, 4),
        M::Movsq => (Kind::Movs, 8),
        M::Lodsb => (Kind::Lods, 1),
        M::Lodsw => (Kind::Lods, 2),
        M::Lodsd => (Kind::Lods, 4),
        M::Lodsq => (Kind::Lods, 8),
        M::Scasb => (Kind::Scas, 1),
        M::Scasw => (Kind::Scas, 2),
        M::Scasd => (Kind::Scas, 4),
        M::Scasq => (Kind::Scas, 8),
        M::Cmpsb => (Kind::Cmps, 1),
        M::Cmpsw => (Kind::Cmps, 2),
        M::Cmpsd => (Kind::Cmps, 4),
        M::Cmpsq => (Kind::Cmps, 8),
        _ => return None,
    })
}

/// Как инструкция повторяется.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Repeat {
    /// Без префикса: один раз.
    Once,
    /// `rep`: пока счётчик не ноль.
    WhileCount,
    /// `repe`/`repne`: пока счётчик не ноль и `ZF` равен этому значению.
    WhileCountAndZf(u64),
}

/// `f3` на `stos`/`movs`/`lods` — простой `rep` (и `f2` там же — тоже:
/// процессор их не различает); на `scas`/`cmps` `f3` — `repe`, `f2` — `repne`.
fn repeat(insn: &Instruction, kind: Kind) -> Repeat {
    let f3 = insn.has_rep_prefix() || insn.has_repe_prefix();
    let f2 = insn.has_repne_prefix();
    if !(f3 || f2) {
        return Repeat::Once;
    }
    match kind {
        Kind::Scas | Kind::Cmps => Repeat::WhileCountAndZf(u64::from(f3)),
        Kind::Stos | Kind::Movs | Kind::Lods => Repeat::WhileCount,
    }
}

/// Ширина адреса строковой инструкции в байтах — по виду операндов, а не
/// по режиму: префикс `67` меняет её, и декодер это уже учёл в имени вида.
fn address_width(insn: &Instruction) -> Option<u16> {
    (0..insn.op_count()).find_map(|i| match insn.op_kind(i) {
        OpKind::MemorySegSI | OpKind::MemorySegDI | OpKind::MemoryESDI => Some(2),
        OpKind::MemorySegESI | OpKind::MemorySegEDI | OpKind::MemoryESEDI => Some(4),
        OpKind::MemorySegRSI | OpKind::MemorySegRDI | OpKind::MemoryESRDI => Some(8),
        _ => None,
    })
}

impl super::X86Lifter {
    pub(super) fn lift_string(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let m = insn.mnemonic();
        let (kind, w) = classify(m).ok_or_else(|| LiftError::Unsupported(format!("{m:?}")))?;
        let rep = repeat(insn, kind);
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        // Префикс размера адреса (`esi`/`edi` в 64-битном режиме) — отказ,
        // по той же причине, что в `effective_address`: складывать шаг с
        // половиной регистра значило бы считать не тот адрес молча.
        if address_width(insn) != Some(ptr) {
            return Err(LiftError::Unsupported(format!("{m:?} with an address-size override")));
        }
        // Источник `[si]` может нести сегментный префикс; `fs:`/`gs:` — база,
        // которую здесь никто не прибавляет, и молча выбросить её нельзя.
        // Остальные в плоской модели — ноль, как в `effective_address`.
        match insn.segment_prefix() {
            Register::None | Register::CS | Register::DS | Register::ES | Register::SS => {}
            seg => return Err(LiftError::Unsupported(format!("{m:?} с сегментом {seg:?}"))),
        }

        let mut e = Emitter::new(out, insn.ip());
        // `rsi` и `rdi` — смещения 6·8 и 7·8 в порядке кодирования x86, в
        // ширине указателя: в 32-битном режиме это `esi`/`edi`.
        let si = Varnode::reg(48, ptr);
        let di = Varnode::reg(56, ptr);
        let acc = Varnode::reg(0, w);

        // `rcx` — шириной адреса: в 32-битном режиме это `ecx`. Смещение 8
        // — порядок кодирования x86, как у `si`/`di` выше.
        let cx = Varnode::reg(8, ptr);
        let next = Varnode::constant(insn.next_ip(), 8);
        let this = Varnode::constant(insn.ip(), 8);

        // Виток начинается с проверки счётчика: при нуле тело не исполняется
        // ни разу, и флаги `scas`/`cmps` остаются какими были — как на
        // процессоре. Переход — на следующую инструкцию по адресу; CFG
        // видит его ребром «дальше», интерпретатор — выходом из цикла.
        if rep != Repeat::Once {
            let spent = e.temp(1);
            e.binary(OpCode::IntEqual, spent, cx, Varnode::constant(0, ptr));
            e.push(Op::new(OpCode::CBranch, &[next, spent]));
        }

        // step = w − 2·w·DF: `+w` при DF = 0 и `−w` при DF = 1, без ветвления.
        let df = e.temp(ptr);
        e.unary(OpCode::IntZExt, df, DF);
        let twice = e.temp(ptr);
        e.binary(OpCode::IntMult, twice, df, Varnode::constant(u64::from(w) * 2, ptr));
        let step = e.temp(ptr);
        e.binary(OpCode::IntSub, step, Varnode::constant(u64::from(w), ptr), twice);

        // Всё читается до всякой записи: `lods` пишет аккумулятор, которого
        // среди адресов нет, но правило одно на всех, и исключений в нём
        // лучше не заводить.
        let src = if kind.reads_si() {
            let v = e.temp(w);
            e.unary(OpCode::Load, v, si);
            Some(v)
        } else {
            None
        };
        match kind {
            Kind::Stos => e.push(Op::new(OpCode::Store, &[di, acc])),
            Kind::Movs => e.push(Op::new(OpCode::Store, &[di, src.expect("movs читает si")])),
            Kind::Lods => {
                // По имени, а не смещением: `lodsd` в 64-битном режиме пишет
                // `eax` и обнуляет верх `rax`, и решает это `write_register`.
                let ax = match w {
                    1 => Register::AL,
                    2 => Register::AX,
                    4 => Register::EAX,
                    _ => Register::RAX,
                };
                write_register(&mut e, ax, src.expect("lods читает si"), bits).ok_or_else(
                    || LiftError::Unsupported(format!("{m:?}: регистр {ax:?} за пределами модели")),
                )?;
            }
            Kind::Scas => {
                let mem = e.temp(w);
                e.unary(OpCode::Load, mem, di);
                compare_flags(&mut e, acc, mem);
            }
            Kind::Cmps => {
                let mem = e.temp(w);
                e.unary(OpCode::Load, mem, di);
                compare_flags(&mut e, src.expect("cmps читает si"), mem);
            }
        }
        if kind.reads_si() {
            e.binary(OpCode::IntAdd, si, si, step);
        }
        if kind.uses_di() {
            e.binary(OpCode::IntAdd, di, di, step);
        }

        match rep {
            Repeat::Once => {}
            Repeat::WhileCount | Repeat::WhileCountAndZf(_) => {
                e.binary(OpCode::IntSub, cx, cx, Varnode::constant(1, ptr));
                if let Repeat::WhileCountAndZf(want) = rep {
                    // `repe` продолжает при ZF = 1, `repne` — при ZF = 0;
                    // выход — когда ZF не тот.
                    let stop = e.temp(1);
                    e.binary(OpCode::IntNotEqual, stop, ZF, Varnode::constant(want, 1));
                    e.push(Op::new(OpCode::CBranch, &[next, stop]));
                }
                // Назад на себя: RIP процессора стоит на этой инструкции,
                // пока цикл не кончится, — переход говорит ровно это.
                e.push(Op::new(OpCode::Branch, &[this]));
            }
        }
        Ok(())
    }
}

/// Флаги `cmp a, b` — та же формула, что у `sub` в `alu.rs`: результат
/// считается и выбрасывается, он существует ради флагов.
fn compare_flags(e: &mut Emitter<'_>, a: Varnode, b: Varnode) {
    let result = e.temp(a.size);
    e.binary(OpCode::IntSub, result, a, b);
    e.binary(OpCode::IntLess, CF, a, b);
    e.binary(OpCode::IntSBorrow, OF, a, b);
    aux_flag(e, a, b, true);
    alu_result_flags(e, result);
}
