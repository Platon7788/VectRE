//! Лифтер x86 — одно из двух мест в VectRE, знающих, что такая архитектура
//! существует.

mod alu;
mod bits;
mod cmpxchg;
mod control;
mod data;
mod eflags;
mod intrinsic;
mod mul;
mod opaque;
mod operand;
pub mod regfile;
pub mod scalar_fp;
mod shift;
mod sse;
mod string;
mod x87;
mod x87_entry;
mod x87_helper;
mod x87_ops;
mod zero_count;

pub use intrinsic::is_trap;
pub use opaque::is_value;
pub use x87::{is_x87_call, x87_call};
pub use x87_entry::takes_x87;
pub use x87_helper::{X87Helper, is_left_over};
pub use x87_ops::{is_x87_transfer, status_word, undefined_code};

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
/// Честно — то есть с семантикой, которую оракул сверяет с remu64 на
/// тридцати двух состояниях, — по семействам. Всё, где не сказано иного,
/// поднимается в обоих режимах.
///
/// | Семейство | Что именно |
/// |---|---|
/// | Арифметика и логика | `add`, `sub`, `adc`, `sbb`, `cmp`, `and`, `or`, `xor`, `test`, `inc`, `dec`, `neg`, `not`. У `adc`/`sbb` входной перенос читается до любой записи в `CF`. |
/// | Умножение и деление | `imul` в трёх формах, `mul`, `div`, `idiv`. Флаги, которым SDM не обещает значения, не пишутся вовсе — это правило каждого семейства лифтера, а не одного этого, и с A2c оно действует и там, где раньше не действовало: у сдвигов и логики A2. |
/// | Сдвиги | `shl`, `shr`, `sar`, `shrd`, `shld` — счётчик по маске ширины; у двойных `OF` определён только при единице, `AF` не пишется. |
/// | Повороты | `rol`, `ror`, `rcl`, `rcr` — та же маска; при нулевом маскированном счётчике флаги не тронуты, `OF` определён только при единице. |
/// | Пересылки | `mov`, `lea`, `movzx`, `movsx`, `push`, `pop`, `leave` (две ширины: указатель — шириной стека, `rbp` — шириной операнда), `xchg`, `xadd` (в том числе `xadd r, r` на одном регистре — удваивает, как процессор), `bswap`. |
/// | Расширения аккумулятора | `cbw`, `cwde`, `cwd`, `cdq`; `movsxd`, `cdqe`, `cqo` — только в 64-битном режиме: у первой в 32-битном тот же опкод декодер читает как другую инструкцию, а у двух других 64-битной ширины без `REX.W` попросту нет. |
/// | Флаг направления | `cld`, `std` — `DF` в регистровом файле, строковые его читают. |
/// | Слово флагов | `pushf*`, `popf*` — семь флагов модели поверх `0x202`; биты вне модели константны (`regfile::EFLAGS_FIXED`). |
/// | Байт флагов | `lahf`, `sahf` — SF/ZF/AF/PF/CF через AH; OF/DF и остальные байты аккумулятора сохраняются. В x64 требуется CPUID LAHF-SAHF, проверка наличия CPU feature остаётся вне модели. |
/// | Условные пересылки | шестнадцать `setcc` и шестнадцать `cmovcc`, поимённо — те же условия, что у переходов, без передачи управления. `cmov r, m` читает память при любом условии, как процессор. |
/// | Передача управления | `jmp`, `call`, `ret` и шестнадцать условных переходов; последних отличает `flow_control()`, а не список имён и не `condition_code()` — тот есть и у `setcc`. Косвенная цель остаётся вычисляемой, не нулём. `loop`, `loope`, `loopne`, `jrcxz`, `jecxz` — условие из счётчика, декремент до сравнения. |
/// | SSE-пересылки | `movups`, `movaps`, `movupd`, `movapd`, `movdqa`, `movdqu` целиком; `movsd`, `movss` дорожкой; `movlps`, `movlpd`, `movhps`, `movhpd` половиной; `movd`, `movq` между xmm и общими регистрами или памятью. Выравнивание не моделируется: `movaps` по невыровненному адресу поднимается как `movups`. |
/// | SSE-побитовые | `xorps`, `xorpd`, `pxor`, `andps`, `andpd`, `pand`, `andnps`, `andnpd`, `pandn`, `orps`, `orpd`, `por`. |
/// | Битовые проверки | `bt`, `bts`, `btr`, `btc`: регистровая и памятно-непосредственная формы — бит по модулю ширины; «память + регистр» — битовая строка, адресующая биты за операндом, читается и пишется один байт. Пишется только `CF`. |
/// | Подсчёт нулей | `tzcnt`, `lzcnt`: 16/32/64 бит, нулевой вход даёт ширину; определены только `CF`/`ZF`. Семантика требует BMI1/LZCNT на целевом CPU; fallback этих кодировок в `bsf`/`bsr` без признака не моделируется. |
/// | Сравнение с обменом | `cmpxchg` — полная формула `cmp` с аккумулятором, все шесть флагов; при равенстве приёмник получает источник, иначе — назад то, что прочитал, а аккумулятор при равенстве не пишется вовсе (измерено на хосте и подтверждено remu64). `cmpxchg8b`/`cmpxchg16b` — `edx:eax`/`rdx:rax` против памяти, пишется только `ZF`; `cmpxchg16b` — только в 64-битном режиме. |
/// | Строковые | `stos`, `movs`, `lods`, `scas`, `cmps` в ширинах b/w/d/q, шаг по `DF`; `rep`/`repe`/`repne` — цикл переходами по адресу самой инструкции: проверка счётчика, виток, декремент, для `repe`/`repne` — проверка `ZF`. Строковые `movsd` и `cmpsd` делят мнемонику с SSE и отбираются по `Code` раньше всякого имени. |
/// | Сегментные базы | префиксы `fs:`/`gs:` — ещё одно слагаемое адреса из `FS_BASE`/`GS_BASE`; `cs`/`ds`/`es`/`ss` — база ноль, префикс принимается и ничего не меняет. |
/// | Префикс `lock` | Обычно не меняет подъёма; у `tzcnt`/`lzcnt` недопустимый префикс отвергается. |
/// | `nop` и подсказки | `nop`, `prefetch*`, `pause`, `lfence`, `mfence`, `sfence`, `endbr64`, `endbr32` — принимаются и не производят ни одной операции; это законный исход, отдельный от отказа. |
///
/// Не подъём, но и не отказ — `INTRINSIC`, один узел на инструкцию с
/// номером `Code`: `cpuid`, `rdtsc`, `rdtscp`, `xgetbv`, `int3`, `int n`;
/// скалярная арифметика, сравнения и преобразования SSE с плавающей точкой;
/// упакованные сложение, вычитание и умножение, сдвиги, перестановки,
/// распаковки, сравнения, маски и преобразования xmm; `unpckhpd`, `unpcklpd`,
/// `unpckhps`, `unpcklps`; `pextrb`/`pextrw`/`pextrd`/`pextrq`,
/// `pinsrb`/`pinsrw`/`pinsrd`/`pinsrq` (перечень — в
/// `intrinsic::is_intrinsic`); и `mov r/m, sreg` — три кода одной честной
/// мнемоники `Mov` (`Mov_rm16_Sreg`, `Mov_r32m16_Sreg`, `Mov_r64m16_Sreg`),
/// отобранные по `Code` до диспетчерской ветки `Mov`: сегментный регистр как
/// источник не варнод, и узел о нём просто молчит. Узел называет, что
/// инструкция читает и пишет, и ничего о том, как; неопределённые флаги и у
/// него не пишутся. Перепись считает интринсики отдельно, оракул их не
/// гоняет.
///
/// ## Чего лифтер не поднимает — и почему
///
/// На пяти образах A2c отказов нет (ворота
/// `the_stage_gate_is_zero_refusals_on_every_sample`). Ниже — то, что
/// отказывает по имени или по операнду, потому что до сих пор не
/// встретилось ни в одном из пяти образов, и что первым покажет перепись
/// нового:
///
/// - `mov sreg, r/m16`, дальние переходы и вызовы: селектор сегмента не
///   моделируется. У `mov sreg, r/m16` это та же честная ветка `Mov`, что и
///   у обычных форм, но `write_operand` не находит варнода для сегментного
///   регистра-приёмника — отказ по операнду, той же породы, что у
///   `pxor`/`movd`/`movq` с `mm` ниже; отдельного кода-исключения у этой
///   формы, в отличие от обратной (`mov r/m, sreg`, `INTRINSIC`), нет. У
///   дальней формы отказывает `transfer_target` — ширина цели не
///   указательная. Ноль вхождений на пяти образах.
/// - x87 кроме пересылок double, `fldz`/`fld1`, `fxch`, `fchs`/`fabs` и
///   арифметики-интринсиков (модуль `x87`): `fild`/`fistp`, `fcom`,
///   `fnstsw`, 80-битные `fld`/`fstp` — отказ по имени или операнду.
/// - MMX, AVX/ymm: таких регистров в файле нет; формы `pxor`/`movd`/
///   `movq` с `mm` отказывают на операнде. Ноль вхождений.
/// - `loop`/`jcxz` с 16-битным счётчиком (префикс `67` в 32-битном режиме):
///   `counter_of` знает только 32- и 64-битный счётчик, остальное — отказ.
/// - `bswap r16`: SDM оставляет результат неопределённым.
/// - Строковые с префиксом размера адреса или `fs:`/`gs:` на источнике:
///   считать не тот адрес молча нельзя.
/// - Всё, что не названо выше, — непрозрачный узел (`opaque`) или, если и
///   его не хватает (`enter`, `ins`/`outs`), отказ по имени: инструкция,
///   выпавшая из VIR без отказа, превращается в анализ кода, которого он не
///   видел.
///
/// Список здесь и перепись в `tests/coverage.rs` обязаны совпадать:
/// перепись эту таблицу проверяет числом, и если список здесь однажды
/// разойдётся с тем, что лифтер умеет на самом деле, тест это поймает.
///
/// Обещание проверено, а не заявлено: перепись собирает каждую мнемонику
/// честных веток диспетчера в обоих режимах — двести две формы в 64-битном и сто
/// восемьдесят девять в 32-битном (включая `loope`/`loopne`, которые
/// кодируются в 32-битном режиме так же, как в 64-битном, и раньше в этой
/// ветке переписи названы не были — пробел самой переписи, а не
/// диспетчера), — кроме девяти только 64-битных (`movsxd`, `cdqe`, `cqo`,
/// `cmpxchg16b`, `stosq`, `movsq`, `lodsq`, `scasq`, `cmpsq` — каждой из них
/// для существования нужен `REX.W`, а в 32-битном режиме такого префикса
/// нет) и `nop`, у которого свой тест: ему положено давать ноль операций, и
/// требовать от него операций значило бы требовать неверного.
/// Интринсики — своей таблицей, ровно один узел на кодировку; подсказки —
/// своей, ноль операций. Раньше здесь стояло то же обещание при переписи
/// из двадцати одной мнемоники, то есть примерно половины тогдашнего
/// списка; ревью это посчитало, и с тех пор список рос только вместе с
/// переписью.
pub struct X86Lifter {
    bits: u32,
}

impl X86Lifter {
    /// `bits` — 32 или 64.
    ///
    /// # Panics
    ///
    /// На любой другой разрядности (LIFT-2): лифтер с `bits = 16` молча
    /// считал бы указатель двухбайтовым там, где модель его такого не знает.
    /// Разрядность из недоверенного источника — через [`X86Lifter::try_new`].
    pub fn new(bits: u32) -> Self {
        match Self::try_new(bits) {
            Ok(l) => l,
            Err(e) => panic!("{e}"),
        }
    }

    /// [`X86Lifter::new`] без паники: разрядность, кроме 32 и 64, — отказ.
    pub fn try_new(bits: u32) -> Result<Self, LiftError> {
        match bits {
            32 | 64 => Ok(Self { bits }),
            other => Err(LiftError::Unsupported(format!(
                "x86 lifter for {other}-bit mode: expected 32 or 64"
            ))),
        }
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

    /// Разбиение регистрового файла этого лифтера на слоты SSA.
    ///
    /// Одно и то же для 32- и 64-битного режима: регистровый файл общий,
    /// `layout` от `bits` не зависит.
    pub fn layout(&self) -> vect_ir::RegisterLayout {
        regfile::layout()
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
        // `mov r/m, sreg` — три кода одной честной мнемоники: селектор в
        // модели не живёт, и значение приходит извне — узел без входов с
        // приёмником-выходом. Отбирается по коду, как строковые `movsd`.
        if matches!(
            insn.code(),
            iced_x86::Code::Mov_rm16_Sreg
                | iced_x86::Code::Mov_r32m16_Sreg
                | iced_x86::Code::Mov_r64m16_Sreg
        ) {
            return self.lift_intrinsic(insn, out);
        }
        // The same names also cover MMX and XMM register/memory counts.
        // Only these two legacy SSE2 immediate encodings are modeled here.
        match insn.code() {
            iced_x86::Code::Psrad_xmm_imm8 => return self.lift_xmm_psra::<4>(insn, out),
            iced_x86::Code::Psraw_xmm_imm8 => return self.lift_xmm_psra::<2>(insn, out),
            _ => {}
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
            Mnemonic::Shrd | Mnemonic::Shld => self.lift_double_shift(insn, out),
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
            | Mnemonic::Std
            | Mnemonic::Clc
            | Mnemonic::Stc
            | Mnemonic::Cmc => self.lift_data(insn, out),
            Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => self.lift_pushf(insn, out),
            Mnemonic::Popf | Mnemonic::Popfd | Mnemonic::Popfq => self.lift_popf(insn, out),
            Mnemonic::Lahf | Mnemonic::Sahf => self.lift_flag_byte(insn, out),
            Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc => {
                self.lift_bit_test(insn, out)
            }
            Mnemonic::Tzcnt | Mnemonic::Lzcnt => self.lift_zero_count(insn, out),
            Mnemonic::Cmpxchg | Mnemonic::Cmpxchg8b | Mnemonic::Cmpxchg16b => {
                self.lift_cmpxchg(insn, out)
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
            // `jrcxz` тоже попадают под него и кода условия не имеют: у них
            // своя ветка в `lift_control`, где условие берётся из счётчика.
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
            m if x87::is_x87(m) => self.lift_x87(insn, out),
            m if x87_ops::is_x87_op(m) => self.lift_x87_op(insn, out),
            m if intrinsic::is_hint(m) => Ok(()),
            m if intrinsic::is_intrinsic(m) => self.lift_intrinsic(insn, out),
            _ => self.lift_opaque(insn, out),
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
