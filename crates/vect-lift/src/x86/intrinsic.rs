//! Инструкции, чью семантику стадия намеренно не описывает.
//!
//! Идентичность — `iced::Code`, точная форма кодирования. Не мнемоника:
//! `cvtsi2sd xmm, r32` и `cvtsi2sd xmm, r64` — разные операции. И не строка:
//! после слияния remu64 интерпретатор передаст ту же инструкцию движку по
//! этому же номеру, и число сравнивается, а имя пришлось бы разбирать.
//!
//! Один узел на инструкцию. Входы — всё, что инструкция читает: явные
//! операнды-источники (память — через `Load`, непосредственные — константой
//! своей ширины) и неявные регистры. Выход — одна величина суммарной ширины
//! всех приёмников, которую `SubPiece` раздаёт по кускам: явный приёмник
//! первым, затем неявные в порядке, закреплённом здесь, затем флаги.
//!
//! Что читается и что пишется, говорит декодер (`OpAccess`), а не таблица в
//! этом файле: у `cvttsd2si rax, xmm0` приёмник только пишется, у `addsd`
//! читается и пишется, у `ucomisd` — только читается, и переписывать это от
//! руки значило бы завести вторую редакцию того, что iced уже знает. То же
//! с флагами: какие `comisd` пишет, а какие обнуляет, декодер называет
//! битами; неопределённые остаются нетронутыми и у непрозрачного узла —
//! как у всякого честного подъёма этой стадии. Скалярные `*sd`/`*ss` —
//! исключение по ширине, не по доступу:
//! декодер называет весь xmm, а инструкция трогает только младшую дорожку,
//! и дорожка здесь — то, что записано.

use iced_x86::{
    Code, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register, RflagsBits,
};
use vect_ir::{IntrinsicId, Op, OpCode, Varnode};

use super::operand::{Emitter, op_size, read_operand, write_operand, write_register};
use super::regfile;
use super::x87::is_x87_call;
use crate::LiftError;

/// Мнемоники, которые эта стадия отдаёт в `INTRINSIC`.
///
/// `Cmpsd`/`Cmpss` здесь — SSE-формы: строковая `cmpsd` уходит в
/// `lift_string` по кодировке раньше всякой мнемоники.
pub(super) fn is_intrinsic(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        m,
        M::Cpuid | M::Rdtsc | M::Rdtscp | M::Xgetbv | M::Int3 | M::Int
            | M::Int1 | M::Ud0 | M::Ud1 | M::Ud2
            // Слово управления SSE: MXCSR в модели регистров нет, узел
            // читает или пишет его непрозрачно (`__filter_x86_sse2_floating_point_exception`
            // в CRT x86, `_mm_getcsr`/`_mm_setcsr`).
            | M::Stmxcsr | M::Ldmxcsr
            // Скалярный FP.
            | M::Addsd | M::Subsd | M::Mulsd | M::Divsd | M::Sqrtsd | M::Minsd | M::Maxsd
            | M::Addss | M::Subss | M::Mulss | M::Divss | M::Sqrtss | M::Minss | M::Maxss
            | M::Comisd | M::Ucomisd | M::Comiss | M::Ucomiss
            | M::Cvtsi2sd | M::Cvtsi2ss | M::Cvttsd2si | M::Cvtsd2si | M::Cvtss2sd | M::Cvtsd2ss
            | M::Cvttss2si | M::Cvtss2si
            | M::Cmpsd | M::Cmpss
            // Упакованное.
            | M::Addpd | M::Mulpd | M::Subpd | M::Addps | M::Mulps | M::Subps
            | M::Psrldq | M::Pslldq | M::Psrlq | M::Psllq | M::Psrld | M::Pslld | M::Psrlw | M::Psllw
            | M::Pshufd | M::Pshufb | M::Shufps | M::Shufpd
            | M::Punpcklbw | M::Punpcklwd | M::Punpckldq | M::Punpcklqdq
            | M::Punpckhbw | M::Punpckhwd | M::Punpckhdq | M::Punpckhqdq
            | M::Pcmpeqb | M::Pcmpeqw | M::Pcmpeqd | M::Pcmpgtb | M::Pcmpgtw | M::Pcmpgtd
            | M::Pmovmskb | M::Movmskps | M::Movmskpd
            | M::Paddb | M::Paddw | M::Paddd | M::Paddq | M::Psubb | M::Psubw | M::Psubd | M::Psubq
            | M::Cvtdq2pd | M::Cvtdq2ps | M::Cvtps2pd | M::Cvtpd2ps
            | M::Unpckhpd | M::Unpcklpd | M::Unpckhps | M::Unpcklps
            | M::Pextrb | M::Pextrw | M::Pextrd | M::Pextrq
            | M::Pinsrb | M::Pinsrw | M::Pinsrd | M::Pinsrq
    )
}

/// Whether the node is an instruction that ends the program's path: `int3`,
/// `int 29h` (`__fastfail`), `ud2`.
#[must_use]
pub fn is_trap(id: IntrinsicId) -> bool {
    let code = Code::try_from(id.0 as usize).map(Code::mnemonic);
    use Mnemonic as M;
    matches!(code, Ok(M::Int3 | M::Int | M::Int1 | M::Ud0 | M::Ud1 | M::Ud2))
}

/// Ноль операций: подсказки и барьеры без архитектурного эффекта в
/// однопоточной семантике. Тот же исход, что у `nop`.
///
/// `prefetch*` сюда же, хотя у них есть операнд памяти: адрес вычисляется,
/// но по нему ни читают, ни пишут, и `Load` был бы чтением, которого
/// процессор не делал.
pub(super) fn is_hint(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        m,
        M::Prefetchw
            | M::Prefetcht0
            | M::Prefetcht1
            | M::Prefetcht2
            | M::Prefetchnta
            | M::Pause
            | M::Lfence
            | M::Mfence
            | M::Sfence
            | M::Endbr64
            | M::Endbr32
            // `fnclex` / `fclex` — очищают биты 0-6 x87-status word (флаги
            // исключений FPU). Модель регистров x87 плоская: FSW отдельно
            // не хранится и никто из downstream-кода его не читает — та же
            // семантика, что у nop. Полноценное моделирование FSW — отдельная
            // задача Remu H2. Пока — именуем инструкцию, чтобы census-ворота
            // не видели «refused» на 32-битных бинарях (`SysWOW64\\notepad.exe`
            // в новых Win11-обновлениях). Без имени лифтер молчаливо отказывал.
            // `wait` raises the pending x87 exceptions, which are masked.
            | M::Wait
            | M::Fnclex
            | M::Fclex
    )
}

/// Неявные регистры: что инструкция читает и пишет, не называя.
///
/// Порядок выходов — контракт IR, а не декодера: `cpuid` раздаёт куски в
/// eax, ebx, ecx, edx, счётчики — старшую половину раньше младшей. Имена
/// 32-битные: инструкции пишут 32 бита, а обнуление старшей половины в
/// 64-битном режиме — дело `write_register`, как у всех.
fn implicit(m: Mnemonic) -> (&'static [Register], &'static [Register]) {
    use Register as R;
    match m {
        Mnemonic::Cpuid => (&[R::EAX, R::ECX], &[R::EAX, R::EBX, R::ECX, R::EDX]),
        Mnemonic::Rdtsc => (&[], &[R::EDX, R::EAX]),
        Mnemonic::Rdtscp => (&[], &[R::EDX, R::EAX, R::ECX]),
        Mnemonic::Xgetbv => (&[R::ECX], &[R::EDX, R::EAX]),
        _ => (&[], &[]),
    }
}

/// Ширина дорожки, которую скалярная инструкция трогает в операнде `i`;
/// `None` — операнд берётся целиком.
///
/// Скалярные инструкции трогают в xmm только младшие восемь (`sd`) или
/// четыре (`ss`) байта. У преобразований между ширинами дорожка приёмника
/// и источника разная — по типу с каждой стороны имени; у преобразований
/// между целым и плавающим дорожка есть только с плавающей стороны —
/// целый операнд (`r/m32`, `r/m64`) берётся своей шириной, и приписать ему
/// дорожку значило бы отказать `cvtsi2sd xmm, dword ptr [..]` за то, что
/// четыре байта — не восемь.
fn scalar_lane(m: Mnemonic, i: u32) -> Option<u16> {
    use Mnemonic as M;
    match m {
        M::Addsd
        | M::Subsd
        | M::Mulsd
        | M::Divsd
        | M::Sqrtsd
        | M::Minsd
        | M::Maxsd
        | M::Comisd
        | M::Ucomisd
        | M::Cmpsd => Some(8),
        M::Addss
        | M::Subss
        | M::Mulss
        | M::Divss
        | M::Sqrtss
        | M::Minss
        | M::Maxss
        | M::Comiss
        | M::Ucomiss
        | M::Cmpss => Some(4),
        M::Cvtss2sd => Some(if i == 0 { 8 } else { 4 }),
        M::Cvtsd2ss => Some(if i == 0 { 4 } else { 8 }),
        M::Cvtsi2sd => (i == 0).then_some(8),
        M::Cvtsi2ss => (i == 0).then_some(4),
        M::Cvttsd2si | M::Cvtsd2si => (i == 1).then_some(8),
        M::Cvttss2si | M::Cvtss2si => (i == 1).then_some(4),
        _ => None,
    }
}

/// Дорожка xmm-операнда `i`, если это xmm и инструкция скалярная.
fn xmm_lane(insn: &Instruction, i: u32) -> Option<u16> {
    let is_xmm = insn.op_kind(i) == OpKind::Register && insn.op_register(i).is_xmm();
    scalar_lane(insn.mnemonic(), i).filter(|_| is_xmm)
}

/// Младшие `lane` байт регистра в операнде `i`.
fn lane_of(insn: &Instruction, i: u32, lane: u16) -> Result<Varnode, LiftError> {
    regfile::varnode_of(insn.op_register(i))
        .map(|full| Varnode::reg(full.offset, lane))
        .ok_or_else(|| unsupported_operand(insn, i))
}

/// Ширина непосредственного операнда по его кодировке.
///
/// Не `read_operand`: тот берёт ширину у соседнего операнда, что верно для
/// арифметики (`add rax, 1` считает в восьми байтах) и неверно здесь —
/// `pshufd xmm, xmm, imm8` сделало бы из байта шестнадцатибайтовую константу.
pub(super) fn immediate_width(kind: OpKind) -> Option<u16> {
    match kind {
        OpKind::Immediate8 => Some(1),
        OpKind::Immediate16 | OpKind::Immediate8to16 => Some(2),
        OpKind::Immediate32 | OpKind::Immediate8to32 => Some(4),
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => Some(8),
        _ => None,
    }
}

pub(super) fn reads(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

pub(super) fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

/// Флаги маски iced — варнодами, в порядке регистрового файла.
///
/// Флаг вне модели (IF, AC, флаги x87) — отказ всей инструкции: узел,
/// молча не назвавший один из своих выходов, был бы неполной правдой.
pub(super) fn flags_in(mask: u32, m: Mnemonic) -> Result<Vec<Varnode>, LiftError> {
    let mut out = Vec::new();
    for bit in (0..u32::BITS).map(|i| 1u32 << i).filter(|b| mask & b != 0) {
        let flag = match bit {
            RflagsBits::CF => regfile::CF,
            RflagsBits::PF => regfile::PF,
            RflagsBits::AF => regfile::AF,
            RflagsBits::ZF => regfile::ZF,
            RflagsBits::SF => regfile::SF,
            RflagsBits::OF => regfile::OF,
            RflagsBits::DF => regfile::DF,
            _ => {
                return Err(LiftError::Unsupported(format!("{m:?} трогает флаг вне модели")));
            }
        };
        out.push(flag);
    }
    out.sort_by_key(|v| v.offset);
    Ok(out)
}

thread_local! {
    /// Фабрика iced держит буферы регистров и памяти; новая на каждый
    /// интринсик — две аллокации на инструкцию (LIFT-2). Своя на поток:
    /// лифтер `Sync`, а фабрика — изменяемое состояние.
    static INFO_FACTORY: std::cell::RefCell<InstructionInfoFactory> =
        std::cell::RefCell::new(InstructionInfoFactory::new());
}

/// Доступ к операндам инструкции — всё, что лифту интринсика нужно от
/// `InstructionInfo`, скопированное из общей фабрики потока.
struct OpAccesses([OpAccess; OpAccesses::MAX]);

impl OpAccesses {
    /// Операндов у инструкции iced — не больше пяти.
    const MAX: usize = 5;

    fn of(insn: &Instruction) -> Self {
        INFO_FACTORY.with_borrow_mut(|factory| {
            let info = factory.info(insn);
            Self(std::array::from_fn(|i| info.op_access(i as u32)))
        })
    }

    fn op_access(&self, operand: u32) -> OpAccess {
        self.0.get(operand as usize).copied().unwrap_or(OpAccess::None)
    }
}

fn unsupported_operand(insn: &Instruction, index: u32) -> LiftError {
    LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index }
}

impl super::X86Lifter {
    /// Имя интринсика — точная кодировка iced, как её печатает `Debug`.
    ///
    /// `None` для номера, за которым нет кодировки: такой мог прийти только
    /// не от этого лифтера, и выдумывать ему имя незачем.
    pub fn intrinsic_name(id: IntrinsicId) -> Option<String> {
        if let Some(name) = super::x87_helper::name(id) {
            return Some(name);
        }
        let (code, part) = super::opaque::encoding(id);
        let name = match Code::try_from(code as usize) {
            _ if is_x87_call(id) => "X87_call".to_owned(),
            Ok(code) => format!("{code:?}"),
            Err(_) => return None,
        };
        Some(if part == 0 { name } else { format!("{name}_part{part}") })
    }

    pub(super) fn lift_intrinsic(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let m = insn.mnemonic();
        let mut e = Emitter::new(out, insn.ip());
        let id = IntrinsicId(insn.code() as u32);
        let info = OpAccesses::of(insn);

        let (implicit_ins, implicit_outs) = implicit(m);
        let mut inputs: Vec<Varnode> = Vec::new();
        // Явный приёмник — не больше одного: операнд и его ширина. Второй
        // был бы формой, которой этот файл не ждал, — отказ.
        let mut explicit_out: Option<(u32, u16)> = None;

        for i in 0..insn.op_count() {
            let kind = insn.op_kind(i);
            if !matches!(kind, OpKind::Register | OpKind::Memory) {
                let width = immediate_width(kind).ok_or_else(|| unsupported_operand(insn, i))?;
                inputs.push(Varnode::constant(insn.immediate(i), width));
                continue;
            }
            // Сегментный регистр: варнода нет, и это не отказ — узел честно
            // не называет вход, которого в модели нет. Только как источник:
            // `mov sreg, r/m16` сюда не попадает — это честная ветка `Mov`
            // диспетчера, и отказывает она позже, в `write_operand`, где для
            // сегментного регистра-приёмника варнода тоже нет.
            if kind == OpKind::Register && insn.op_register(i).is_segment_register() {
                if writes(info.op_access(i)) {
                    return Err(unsupported_operand(insn, i));
                }
                continue;
            }
            // Память у скалярной инструкции декодер называет шириной дорожки
            // (`m64` у `sd`, `m32` у `ss`); иная ширина — не та форма, что
            // здесь предполагается.
            if let (Some(lane), OpKind::Memory) = (scalar_lane(m, i), kind)
                && op_size(insn, i) != Some(lane)
            {
                return Err(unsupported_operand(insn, i));
            }
            let access = info.op_access(i);
            if reads(access) {
                inputs.push(match xmm_lane(insn, i) {
                    Some(lane) => lane_of(insn, i, lane)?,
                    None => read_operand(&mut e, insn, i, ptr)?,
                });
            }
            if writes(access) {
                if explicit_out.is_some() {
                    return Err(unsupported_operand(insn, i));
                }
                let width = match xmm_lane(insn, i) {
                    Some(lane) => lane,
                    None => op_size(insn, i).ok_or_else(|| unsupported_operand(insn, i))?,
                };
                explicit_out = Some((i, width));
            }
        }
        for &r in implicit_ins {
            inputs.push(regfile::varnode_of(r).expect("неявный регистр есть в модели"));
        }

        // Флаги: записанные — выходы узла, обнулённые и установленные —
        // константы. Кто из них кто, декодер говорит прямо. Неопределённые
        // не трогаются — то же правило, что у `mul` и `bt`: флаг, которому
        // архитектура не обещает значения, не пишется вовсе.
        let flag_outs = flags_in(insn.rflags_written(), m)?;
        let flag_cleared = flags_in(insn.rflags_cleared(), m)?;
        let flag_set = flags_in(insn.rflags_set(), m)?;

        let implicit_outs: Vec<Varnode> = implicit_outs
            .iter()
            .map(|&r| regfile::varnode_of(r).expect("неявный регистр есть в модели"))
            .collect();
        let total: u16 = explicit_out.map_or(0, |(_, width)| width)
            + implicit_outs.iter().chain(&flag_outs).map(|v| v.size).sum::<u16>();

        // Суммарный выход ложится в один временный, а временные идут с шагом
        // в шестнадцать байт (`Emitter::temp`): шире — и узел затёр бы
        // соседа. Ни одна инструкция из списка сегодня сюда не доходит —
        // самое широкое: `cpuid` с четырьмя 32-битными приёмниками и целый
        // xmm, оба ровно шестнадцать, — но «сегодня» не довод, когда список
        // растёт табличкой, а xmm-приёмник с флагами рядом уже не влез бы:
        // отказ здесь честнее тихого перекрытия, которое всплыло бы только
        // у оракула.
        if total > 16 {
            return Err(LiftError::Unsupported(format!(
                "{m:?}: суммарный выход интринсика в {total} байт шире временного"
            )));
        }

        if total == 0 {
            // `int3`, `int n`: узел без выхода — это и есть правда о них.
            e.push(Op::new(OpCode::Intrinsic(id), &inputs));
        } else {
            let result = e.temp(total);
            e.push(Op::with_output(OpCode::Intrinsic(id), result, &inputs));

            // Раздать куски: явный приёмник — первый (младший), затем
            // неявные, затем флаги.
            let mut off: u64 = 0;
            let mut take = |e: &mut Emitter<'_>, size: u16| {
                let piece = e.temp(size);
                e.binary(OpCode::SubPiece, piece, result, Varnode::constant(off, 1));
                off += u64::from(size);
                piece
            };
            if let Some((i, width)) = explicit_out {
                let piece = take(&mut e, width);
                match xmm_lane(insn, i) {
                    Some(lane) => {
                        let dst = lane_of(insn, i, lane)?;
                        e.unary(OpCode::Copy, dst, piece);
                    }
                    None => write_operand(&mut e, insn, i, piece, ptr, bits)?,
                }
            }
            for (&r, dst) in implicit(m).1.iter().zip(&implicit_outs) {
                let piece = take(&mut e, dst.size);
                write_register(&mut e, r, piece, bits).expect("неявный регистр есть в модели");
            }
            for f in &flag_outs {
                let piece = take(&mut e, f.size);
                e.unary(OpCode::Copy, *f, piece);
            }
        }

        for f in flag_cleared {
            e.unary(OpCode::Copy, f, Varnode::constant(0, 1));
        }
        for f in flag_set {
            e.unary(OpCode::Copy, f, Varnode::constant(1, 1));
        }
        Ok(())
    }
}
