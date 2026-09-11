//! Лифтер x86 — одно из двух мест в VectRE, знающих, что такая архитектура
//! существует.

mod alu;
mod bits;
mod control;
mod data;
mod intrinsic;
mod mul;
mod operand;
pub mod regfile;
mod shift;
mod sse;
mod string;

use iced_x86::{Instruction, Mnemonic};
use vect_ir::FuncIr;

use crate::{LiftError, Lifter};

use alu::alu_result_flags;

/// Подъём x86 в VIR-Low.
///
/// Одна структура на оба режима: 64- и 32-битный различаются шириной
/// указателя и ничем больше в том, что поднимает эта стадия. Регистровый файл
/// у них общий — `ESP` это то же смещение, что `RSP`, только окно уже.
///
/// ## Что эта стадия поднимает
///
/// - Арифметика и логика: `add`, `sub`, `cmp`, `and`, `or`, `xor`, `test`,
///   `inc`, `dec`, `neg`, `not`.
/// - Сдвиги: `shl`, `shr`, `sar`.
/// - Повороты: `rol`, `ror`, `rcl`, `rcr`.
/// - Умножение и деление: `imul` во всех трёх формах, `mul`, `div`, `idiv`.
/// - Движение данных: `mov`, `lea`, `movzx`, `movsx`, `push`, `pop`, `leave`,
///   `xchg`, `xadd`, `bswap`.
/// - Знаковые расширения аккумулятора: `cbw`, `cwde`, `cwd`, `cdq`.
/// - `movsxd`, `cdqe`, `cqo` — только в 64-битном режиме: у первой в
///   32-битном тот же опкод декодер читает как другую инструкцию, а у двух
///   других 64-битной ширины без `REX.W` попросту нет.
/// - Передача управления: `jmp`, `call`, `ret` и все шестнадцать условных
///   переходов (`flow_control()` отличает их от прочего, а не список имён).
/// - Условные пересылки: шестнадцать `setcc` и шестнадцать `cmovcc` — те же
///   условия, что у переходов, но без передачи управления; перечислены
///   поимённо.
/// - `nop` — принимается и не производит ни одной операции; это законный
///   исход, отдельный от отказа.
/// - SSE-пересылки: `movups`, `movaps`, `movupd`, `movapd`, `movdqa`,
///   `movdqu` целиком; `movsd`, `movss` дорожкой; `movlps`, `movlpd`,
///   `movhps`, `movhpd` половиной; `movd`, `movq` между xmm и общими
///   регистрами или памятью. Формы с MMX — отказ.
/// - SSE-побитовые: `xorps`, `xorpd`, `pxor`, `andps`, `andpd`, `pand`,
///   `andnps`, `andnpd`, `pandn`, `orps`, `orpd`, `por`.
/// - Битовые проверки: `bt`, `bts`, `btr`, `btc`, включая форму с памятью
///   и регистровым смещением, которая адресует биты за операндом.
/// - Одиночные строковые: `stos`, `movs`, `lods`, `scas`, `cmps` в ширинах
///   b/w/d/q; `rep`-формы — отказ. `cld`, `std`.
/// - Префикс `lock` не меняет подъёма: ни одна ветка на него не смотрит.
/// - Подсказки без архитектурного эффекта — `prefetch*`, `pause`, `lfence`,
///   `mfence`, `sfence`, `endbr64`, `endbr32` — принимаются, как `nop`, и не
///   производят ни одной операции.
/// - `INTRINSIC`: `cpuid`, `rdtsc`, `rdtscp`, `xgetbv`, `int3`, `int n`,
///   скалярная и упакованная арифметика SSE с плавающей точкой, сравнения,
///   преобразования, перестановки и сдвиги xmm (перечень — в
///   `intrinsic::is_intrinsic`). Это не подъём: узел называет, что
///   инструкция читает и пишет, и ничего о том, как. Перепись считает их
///   отдельно, оракул не гоняет.
///
/// Всё это — для обеих ширин, 32 и 64 бит. Список здесь и перепись в
/// `tests/coverage.rs` обязаны совпадать: перепись эту таблицу проверяет
/// числом, и если список здесь однажды разойдётся с тем, что лифтер умеет на
/// самом деле, тест это поймает.
///
/// Обещание проверено, а не заявлено: перепись собирает каждую мнемонику
/// этого списка в обоих режимах, кроме трёх только 64-битных и `nop`, у
/// которого свой тест — ему положено давать ноль операций, и требовать от
/// него операций значило бы требовать неверного. Раньше здесь стояло то же
/// обещание при переписи из двадцати одной мнемоники, то есть примерно
/// половины списка; ревью это посчитало.
pub struct X86Lifter {
    bits: u32,
}

impl X86Lifter {
    /// `bits` — 32 или 64.
    pub fn new(bits: u32) -> Self {
        Self { bits }
    }

    /// Декодировать одну инструкцию из начала `bytes` и поднять её.
    ///
    /// Возвращает длину разобранной инструкции, чтобы вызывающий шёл дальше
    /// сам. Существует ради тех, у кого есть байты и адрес, но нет причины
    /// знать про iced: командная строка — первый такой, и без этого входа
    /// ей пришлось бы тянуть декодер x86 к себе, то есть завести третье
    /// место в VectRE, знающее про эту архитектуру.
    ///
    /// Нерасшифруемые байты — отказ, а не длина: длина у них была бы
    /// выдумкой, и вызывающий, шагнув на неё, разбирал бы мусор с
    /// уверенным видом.
    pub fn lift_bytes(&self, bytes: &[u8], addr: u64, out: &mut FuncIr) -> Result<u8, LiftError> {
        use iced_x86::{Decoder, DecoderOptions};

        let mut decoder = Decoder::with_ip(self.bits, bytes, addr, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            return Err(LiftError::Unsupported(format!("байты по {addr:#x} не декодируются")));
        }
        self.lift(&insn, out)?;
        Ok(insn.len() as u8)
    }
}

impl Lifter for X86Lifter {
    type Insn = Instruction;

    fn lift(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
        // Строковые `movsd` и `cmpsd` делят мнемонику с SSE, и различает их
        // только кодировка: по мнемонике `Movsd` уходит в SSE, `Cmpsd` — в
        // интринсик. Поэтому эти две кодировки отбираются раньше всякого
        // имени.
        if matches!(insn.code(), iced_x86::Code::Movsd_m32_m32 | iced_x86::Code::Cmpsd_m32_m32) {
            return self.lift_string(insn, out);
        }
        match insn.mnemonic() {
            Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Adc
            | Mnemonic::Sbb
            | Mnemonic::Cmp
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Test
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Not => self.lift_alu(insn, out),
            Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar => self.lift_shift(insn, out),
            Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr => {
                self.lift_rotate(insn, out)
            }
            Mnemonic::Imul | Mnemonic::Mul | Mnemonic::Div | Mnemonic::Idiv => {
                self.lift_mul(insn, out)
            }
            Mnemonic::Mov
            | Mnemonic::Lea
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Push
            | Mnemonic::Pop
            | Mnemonic::Leave
            | Mnemonic::Cbw
            | Mnemonic::Cwde
            | Mnemonic::Cdqe
            | Mnemonic::Cwd
            | Mnemonic::Cdq
            | Mnemonic::Cqo
            | Mnemonic::Xchg
            | Mnemonic::Xadd
            | Mnemonic::Bswap
            | Mnemonic::Cld
            | Mnemonic::Std => self.lift_data(insn, out),
            Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc => {
                self.lift_bit_test(insn, out)
            }
            // Без `Movsd` и `Cmpsd`: их строковые кодировки отобраны выше, а
            // векторные — не отсюда.
            Mnemonic::Stosb
            | Mnemonic::Stosw
            | Mnemonic::Stosd
            | Mnemonic::Stosq
            | Mnemonic::Movsb
            | Mnemonic::Movsw
            | Mnemonic::Movsq
            | Mnemonic::Lodsb
            | Mnemonic::Lodsw
            | Mnemonic::Lodsd
            | Mnemonic::Lodsq
            | Mnemonic::Scasb
            | Mnemonic::Scasw
            | Mnemonic::Scasd
            | Mnemonic::Scasq
            | Mnemonic::Cmpsb
            | Mnemonic::Cmpsw
            | Mnemonic::Cmpsq => self.lift_string(insn, out),
            Mnemonic::Jmp | Mnemonic::Call | Mnemonic::Ret => self.lift_control(insn, out),
            // `setcc` и `cmovcc` — поимённо, шестнадцать и шестнадцать, хотя
            // и у них есть `condition_code()`. Свойством было бы «код условия
            // есть, а перехода нет» — два признака, один с отрицанием, и на
            // первом из них эта стадия уже обжигалась (см. ниже). Список
            // длиннее свойства, зато его проверяет перепись — каждое имя, в
            // обоих режимах; пропуск в свойстве не проверил бы никто.
            Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Sete
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Setne
            | Mnemonic::Setno
            | Mnemonic::Setnp
            | Mnemonic::Setns
            | Mnemonic::Seto
            | Mnemonic::Setp
            | Mnemonic::Sets => self.lift_setcc(insn, out),
            Mnemonic::Cmova
            | Mnemonic::Cmovae
            | Mnemonic::Cmovb
            | Mnemonic::Cmovbe
            | Mnemonic::Cmove
            | Mnemonic::Cmovg
            | Mnemonic::Cmovge
            | Mnemonic::Cmovl
            | Mnemonic::Cmovle
            | Mnemonic::Cmovne
            | Mnemonic::Cmovno
            | Mnemonic::Cmovnp
            | Mnemonic::Cmovns
            | Mnemonic::Cmovo
            | Mnemonic::Cmovp
            | Mnemonic::Cmovs => self.lift_cmovcc(insn, out),
            // Условные переходы не перечисляются поимённо: их шестнадцать.
            // Но отбирать их по `condition_code()` нельзя, и это стоило
            // отдельной находки: код условия есть ещё у `setcc` и `cmovcc`,
            // которые никуда не переходят. Они попадали сюда и поднимались
            // как условный переход по адресу ноль — пересылка данных,
            // превращённая в ветвление, с выдуманной целью впридачу. Нашлось
            // это не тестом, а прогоном по настоящему `notepad.exe`: в
            // тысяче инструкций таких оказалось шесть. Теперь у них свои
            // ветки выше, но правило осталось: свойство здесь — не код
            // условия.
            //
            // `flow_control()` отвечает на тот вопрос, который здесь и
            // задаётся, — уходит ли отсюда управление условно. `loop` и
            // `jrcxz` тоже попадают под него и кода условия не имеют: они
            // получат отказ в `condition`, что для этой стадии верно.
            _ if insn.flow_control() == iced_x86::FlowControl::ConditionalBranch => {
                self.lift_control(insn, out)
            }
            // `nop` не наблюдаем ни в одном регистре и ни в одном флаге —
            // корректный подъём для неё пуст.
            Mnemonic::Nop => Ok(()),
            // SSE — только то, что выражается пересылкой и побитовой
            // операцией. `movsd` здесь — только векторная: строковая с той
            // же мнемоникой ушла в `lift_string` по кодировке выше.
            Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Movupd
            | Mnemonic::Movapd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Movsd
            | Mnemonic::Movss
            | Mnemonic::Movlpd
            | Mnemonic::Movlps
            | Mnemonic::Movhpd
            | Mnemonic::Movhps
            | Mnemonic::Movd
            | Mnemonic::Movq
            | Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Pxor
            | Mnemonic::Andps
            | Mnemonic::Andpd
            | Mnemonic::Pand
            | Mnemonic::Andnps
            | Mnemonic::Andnpd
            | Mnemonic::Pandn
            | Mnemonic::Orps
            | Mnemonic::Orpd
            | Mnemonic::Por => self.lift_sse(insn, out),
            // После всех честных веток и до отказа: что инструкция не
            // поднимается, ещё не значит, что её можно не назвать.
            m if intrinsic::is_hint(m) => Ok(()),
            m if intrinsic::is_intrinsic(m) => self.lift_intrinsic(insn, out),
            m => Err(LiftError::Unsupported(format!("{m:?}"))),
        }
    }

    fn pointer_size(&self) -> u16 {
        (self.bits / 8) as u16
    }
}

impl X86Lifter {
    pub(super) fn bits_inner(&self) -> u32 {
        self.bits
    }

    pub(super) fn pointer_size_inner(&self) -> u16 {
        (self.bits / 8) as u16
    }
}
