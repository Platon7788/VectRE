//! Дифференциальный оракул: поднятая семантика против настоящей.
//!
//! remu64 прошёл дифференциальную проверку против настоящего исполнения на
//! хосте, поэтому сравнение с ним — не «две мои реализации согласны друг с
//! другом», а «моя согласна с железом через посредника, который согласен с
//! железом».

#![allow(dead_code)]

// Состояния — общие для всех оракулов, живут в интерпретаторе (см.
// `vect_vir_interp::states`); здесь — под прежним именем.
pub use vect_vir_interp::states as state;

mod eval;

use iced_x86::code_asm::{CodeAssembler, CodeLabel, IcedError};
use iced_x86::{Decoder, DecoderOptions, Instruction, OpKind};
use remu64::hooks::NoHooks;
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Engine, EngineMode, Flags, Permission, Register as RemuReg, RunStop};
use state::{DATA, PAGE, State, states};
use vect_ir::{FuncIr, Varnode};
use vect_lift::x86::{X86Lifter, regfile};
use vect_lift::{LiftError, Lifter};
use vect_vir_interp::{Machine, Stop};

/// Куда кладётся код под проверкой.
const CODE: u64 = 0x1_0000;
/// Стек внутри отображённой страницы, чтобы push и pop были законны.
///
/// Один и тот же во всех состояниях: случайный стек — не состояние, а
/// ошибка страницы, и падение эмулятора на нём ничего не сказало бы о
/// лифтере. Базы `fs` и `gs` — там же и по той же причине, но лежат в
/// `State`.
const STACK: u64 = DATA + 0x800;
/// Топливо интерпретатора на одно состояние — **передач управления**
/// (`InterpError::OutOfFuel`), не операций: `rep` со счётчиком до 64 —
/// по одному `CBranch` на виток, то есть десятки; запас — в сотни раз.
const FUEL: usize = 20_000;

/// Регистры, которые оракул заполняет и сравнивает, в порядке нашего
/// регистрового файла.
///
/// Таблица по именам, а не по индексам: у `remu64::Register` порядок
/// перечисления другой (`RAX, RBX, RCX, RDX, RSI, RDI, …`), и совпадения
/// смещений с нашими нет. Это проверено, а не предположено.
const GP: &[(u64, RemuReg, &str)] = &[
    (0, RemuReg::RAX, "rax"),
    (8, RemuReg::RCX, "rcx"),
    (16, RemuReg::RDX, "rdx"),
    (24, RemuReg::RBX, "rbx"),
    (32, RemuReg::RSP, "rsp"),
    (40, RemuReg::RBP, "rbp"),
    (48, RemuReg::RSI, "rsi"),
    (56, RemuReg::RDI, "rdi"),
    (64, RemuReg::R8, "r8"),
    (72, RemuReg::R9, "r9"),
    (80, RemuReg::R10, "r10"),
    (88, RemuReg::R11, "r11"),
    (96, RemuReg::R12, "r12"),
    (104, RemuReg::R13, "r13"),
    (112, RemuReg::R14, "r14"),
    (120, RemuReg::R15, "r15"),
];

/// Векторные регистры по номерам — тоже таблицей по именам, а не
/// арифметикой над `remu64::Register`: порядок его перечисления — его
/// дело, и ставить на него сравнение значило бы проверять чужой enum.
const XMM: [RemuReg; 16] = [
    RemuReg::XMM0,
    RemuReg::XMM1,
    RemuReg::XMM2,
    RemuReg::XMM3,
    RemuReg::XMM4,
    RemuReg::XMM5,
    RemuReg::XMM6,
    RemuReg::XMM7,
    RemuReg::XMM8,
    RemuReg::XMM9,
    RemuReg::XMM10,
    RemuReg::XMM11,
    RemuReg::XMM12,
    RemuReg::XMM13,
    RemuReg::XMM14,
    RemuReg::XMM15,
];

/// Чем разошлись исполнители.
#[derive(Debug)]
pub struct Divergence {
    pub what: String,
    /// Номер начального состояния из `state::states()`: по нему падение
    /// воспроизводится без генератора.
    pub state: usize,
    /// `u128`, потому что xmm шире восьми байт; всё остальное расширяется
    /// нулями и печатается так же.
    pub emulated: u128,
    pub lifted: u128,
}

impl std::fmt::Display for Divergence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (состояние #{}): эмулятор {:#x}, лифтер {:#x}",
            self.what, self.state, self.emulated, self.lifted
        )
    }
}

#[derive(Debug)]
pub enum OracleError {
    Assemble(IcedError),
    Lift(LiftError),
    Emulate(String),
    Interpret(String),
    Diverged(Divergence),
}

/// Флаги, которые архитектура оставляет неопределёнными после `insn`
/// (Intel SDM, том 2, раздел «Flags Affected» соответствующей инструкции).
///
/// Сравнивать их — тюнинг под внутренности эмулятора, не проверка
/// семантики: процессор в этих битах отдаёт то, что удобно его схеме, и
/// два разных процессора отдают разное. Лифтер их не пишет, и оракул за
/// них не спрашивает.
///
/// Таблица — рукописная и по SDM, а не `rflags_undefined()` из iced: список
/// исключений оракула должен быть перечислен там, где его читают, и
/// ручаться за него — читающий, а не чужая таблица. Аргумент — инструкция,
/// а не мнемоника, потому что у части инструкций неопределённость зависит
/// от операнда: у поворотов OF определён только при счётчике-единице.
fn undefined_flags(insn: &Instruction) -> Flags {
    use iced_x86::Mnemonic as M;
    match insn.mnemonic() {
        // «The SF, ZF, AF, and PF flags are undefined.»
        M::Imul | M::Mul => Flags::PF | Flags::AF | Flags::ZF | Flags::SF,
        // «The CF, OF, SF, ZF, AF, and PF flags are undefined.»
        M::Div | M::Idiv => Flags::CF | Flags::PF | Flags::AF | Flags::ZF | Flags::SF | Flags::OF,
        // «The CF flag contains the value of the selected bit. The ZF flag
        // is unaffected. The OF, SF, AF, and PF flags are undefined.» CF —
        // тот бит, ради которого инструкция и существует; ZF не
        // неопределён, а нетронут, и это определённость: он обязан остаться
        // каким был, и сравнение с него это спросит. Первая редакция
        // исключала и ZF — цитата из SDM была искажена, и финальное ревью
        // это заметило; лифтер всё это время писал один CF.
        M::Bt | M::Bts | M::Btr | M::Btc => Flags::PF | Flags::AF | Flags::SF | Flags::OF,
        // SDM: CF tests zero input; ZF tests zero count. Compare both.
        M::Tzcnt | M::Lzcnt => Flags::PF | Flags::AF | Flags::SF | Flags::OF,
        // «The OF flag is affected only for single-bit rotates; it is
        // undefined for multi-bit rotates.» А при нулевом счётчике после
        // маски флаги не трогаются вовсе — OF в том числе, и это
        // определено. Поэтому OF исключается, только когда счётчик после
        // маски не ноль и не единица. Счётчик берётся из кодировки и
        // маскируется шириной операнда, как это делает процессор:
        // `ror rax, 64` — ноль, `ror eax, 33` — единица. У формы с `cl`
        // счётчик лежит в состоянии, и оракул не знает, что там, — OF у неё
        // не сравнивается никогда.
        //
        // Первая редакция исключала OF всюду, кроме литеральной единицы, и
        // пропускала лифтер, пишущий OF при нулевом счётчике: проверено
        // мутацией, а не предположено.
        M::Rol | M::Ror | M::Rcl | M::Rcr => {
            if insn.op1_kind() != OpKind::Immediate8 {
                return Flags::OF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 | 1 => Flags::empty(),
                _ => Flags::OF,
            }
        }
        // «The AF flag is undefined.» — для and/or/xor/test.
        M::And | M::Or | M::Xor | M::Test => Flags::AF,
        // «The OF flag is affected only for 1-bit shifts; otherwise, it is
        // undefined. … The AF flag is undefined.» — при ненулевом счётчике;
        // при нуле после маски флаги не тронуты, и это определено. Та же
        // форма, что у поворотов: счётчик из кодировки маскируется шириной;
        // у формы с `cl` счётчик в состоянии — OF и AF не сравниваются.
        M::Shl | M::Shr | M::Sar => {
            if insn.op1_kind() != OpKind::Immediate8 {
                return Flags::OF | Flags::AF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 => Flags::empty(),
                1 => Flags::AF,
                _ => Flags::OF | Flags::AF,
            }
        }
        // «If the count is 1, OF is set if a sign change occurred; otherwise
        // it is undefined. … AF is undefined» (при ненулевом счётчике).
        // Счётчик — операнд 2, маскируется шириной; у формы с `cl` он в
        // состоянии, и OF с AF не сравниваются никогда.
        M::Shrd | M::Shld => {
            if insn.op2_kind() != OpKind::Immediate8 {
                return Flags::OF | Flags::AF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 => Flags::empty(),
                1 => Flags::AF,
                _ => Flags::OF | Flags::AF,
            }
        }
        _ => Flags::empty(),
    }
}

fn emulate(e: impl std::fmt::Display) -> OracleError {
    OracleError::Emulate(e.to_string())
}

/// Исполнить `code` с [`CODE`] до его конца, не больше `count` инструкций
/// (0 — без лимита). Остановка — только `want`: после любой другой регистры и
/// память — диагностика, не эталон, и сверять с ними лифтер нельзя.
fn run_engine(
    engine: &mut Engine<OwnedMemory>,
    code: &[u8],
    count: usize,
    want: RunStop,
) -> Result<(), OracleError> {
    let end = CODE + code.len() as u64;
    let stop = engine.emu_start_with_reason(CODE, end, 0, count, &mut NoHooks).map_err(emulate)?;
    if stop == want {
        return Ok(());
    }
    let rip = engine.reg_read(RemuReg::RIP);
    Err(OracleError::Emulate(format!("remu64 stopped at {rip:#x} by {stop:?}, not {want:?}")))
}

/// Больше инструкций не исполняет ни один проверяемый кусок кода; зациклившийся
/// останавливается здесь и эталоном не становится.
const STATE_LIMIT: usize = 100_000;

/// Прогон, остановленный не там, где ждали, — ошибка оракула, а не эталон: ни
/// зациклившийся код, ни переход, который дошёл до конца раньше лимита.
#[test]
fn a_run_that_stops_elsewhere_is_not_a_reference() {
    let looped = Oracle::new(64).check(|a| a.jmp(CODE));
    assert!(matches!(looped, Err(OracleError::Emulate(_))), "{looped:?}");
    // mov, mov, cmp, jmp, nop, nop — 10 + 10 + 3 + 2 + 1 + 1 байт.
    let ended = Oracle::new(64).check_branch(0, 0, |a, _| a.jmp(CODE + 27));
    assert!(matches!(ended, Err(OracleError::Emulate(_))), "{ended:?}");
}

fn interp(e: vect_vir_interp::InterpError) -> OracleError {
    OracleError::Interpret(e.to_string())
}

/// Что намеренно испортить в состоянии интерпретатора после подъёма.
///
/// Две порчи, а не одна, потому что сравнений два — общих регистров и
/// векторных, — и тест, доказывающий, что первое умеет падать, про второе
/// не говорит ничего: до xmm он не доходит.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sabotage {
    None,
    /// Подменить `rax`.
    Scalar,
    /// Подменить `xmm0`, оставив общие регистры нетронутыми.
    Vector,
}

pub struct Oracle {
    bits: u32,
    /// The x87 control word the emulator starts with; `None` — its own.
    x87_control: Option<u16>,
}

impl Oracle {
    pub fn new(bits: u32) -> Self {
        Self { bits, x87_control: None }
    }

    /// The emulator starts with the x87 control word `control`.
    pub fn with_x87_control(bits: u32, control: u16) -> Self {
        Self { bits, x87_control: Some(control) }
    }

    /// Маска значащих битов регистра в текущем режиме.
    ///
    /// Флагов это не касается: они однобитные и определены в обоих режимах.
    fn reg_mask(&self) -> u64 {
        if self.bits == 64 { u64::MAX } else { 0xFFFF_FFFF }
    }

    /// Собрать инструкцию, исполнить её обоими способами на каждом начальном
    /// состоянии и сравнить.
    pub fn check(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Result<(), OracleError> {
        self.run(build, Sabotage::None)
    }

    /// The same strict comparison on an explicitly pinned architectural input.
    pub fn check_on_state(
        &mut self,
        st: &State,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Result<(), OracleError> {
        let mut asm = CodeAssembler::new(self.bits).map_err(OracleError::Assemble)?;
        build(&mut asm).map_err(OracleError::Assemble)?;
        self.run_state(&asm.assemble(CODE).map_err(OracleError::Assemble)?, Sabotage::None, 0, st)
    }

    /// То же, но подъём намеренно испорчен.
    ///
    /// Существует ради одного теста: ворота, неспособные упасть, — не ворота.
    pub fn check_against_wrong_lift(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Result<(), OracleError> {
        self.run(build, Sabotage::Scalar)
    }

    /// То же, но испорчен векторный регистр, а общие верны.
    pub fn check_against_wrong_vector_lift(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Result<(), OracleError> {
        self.run(build, Sabotage::Vector)
    }

    /// Собрать `cmp` с заданными операндами и `jcc`, затем сравнить, взят ли
    /// переход.
    ///
    /// Эмулятор отвечает своим `RIP` после исполнения; лифтер — тем, что
    /// сказал `taken_branch`. Это единственный наблюдаемый эффект условного
    /// перехода, и сравнивать его надо отдельно от регистров.
    ///
    /// Возвращает, был ли переход взят, — не ради самого факта, а чтобы тест
    /// мог потребовать обе развязки. Без этого лифтер, вовсе не сообщающий о
    /// переходе, прошёл бы все пары, на которых переход не берётся.
    ///
    /// Ответ — за пару из аргументов. Сверх неё та же проверка гоняется на
    /// паре `(rax, rcx)` из каждого начального состояния: их исход не
    /// возвращается, а только сверяется с эмулятором. Операнды вшиты в код
    /// через `mov`, поэтому на каждую пару код собирается заново — отсюда
    /// `Fn`, а не `FnOnce`.
    pub fn check_branch(
        &mut self,
        lhs: u64,
        rhs: u64,
        build: impl Fn(&mut CodeAssembler, &mut CodeLabel) -> Result<(), IcedError>,
    ) -> Result<bool, OracleError> {
        // Пара из аргументов ни к какому состоянию не относится; номер здесь
        // условный, а воспроизводит падение сама пара, которую сообщение
        // печатает. Кроме неё исход перехода ни от чего не зависит.
        let taken = self.branch_once(lhs, rhs, &build, 0)?;
        for (i, st) in states().iter().enumerate() {
            self.branch_once(st.gp[0], st.gp[1], &build, i)?;
        }
        Ok(taken)
    }

    fn branch_once(
        &mut self,
        lhs: u64,
        rhs: u64,
        build: &impl Fn(&mut CodeAssembler, &mut CodeLabel) -> Result<(), IcedError>,
        state: usize,
    ) -> Result<bool, OracleError> {
        use iced_x86::code_asm::*;

        let mut asm = CodeAssembler::new(self.bits).map_err(OracleError::Assemble)?;
        let mut taken = asm.create_label();
        asm.mov(rax, lhs as i64).map_err(OracleError::Assemble)?;
        asm.mov(rcx, rhs as i64).map_err(OracleError::Assemble)?;
        asm.cmp(rax, rcx).map_err(OracleError::Assemble)?;
        build(&mut asm, &mut taken).map_err(OracleError::Assemble)?;
        asm.nop().map_err(OracleError::Assemble)?;
        asm.set_label(&mut taken).map_err(OracleError::Assemble)?;
        asm.nop().map_err(OracleError::Assemble)?;
        let code = asm.assemble(CODE).map_err(OracleError::Assemble)?;

        // Эмулятор: исполнить всё и посмотреть, где оказался RIP относительно
        // инструкции, следующей за переходом.
        let mut engine = self.engine(&code)?;
        engine.reg_write(RemuReg::RSP, STACK);
        engine.set_fs_base(state::FS_BASE);
        engine.set_gs_base(state::GS_BASE);

        // Три инструкции подготовки, затем переход: останавливаемся сразу
        // после него и читаем RIP.
        // Здесь лимит — и есть точка остановки: до `until` код не доходит.
        run_engine(&mut engine, &code, 4, RunStop::InstructionLimit)?;
        let emulated_rip = engine.reg_read(RemuReg::RIP);

        // Лифтер: поднять те же четыре инструкции и исполнить их.
        let mut decoder = Decoder::with_ip(self.bits, &code, CODE, DecoderOptions::NONE);
        let lifter = X86Lifter::new(self.bits);
        let mut machine = Machine::new(regfile::REG_FILE_BYTES);
        machine.map(DATA, PAGE);
        machine.write(&Varnode::reg(32, 8), STACK).map_err(interp)?;
        machine.write(&regfile::FS_BASE, state::FS_BASE).map_err(interp)?;
        machine.write(&regfile::GS_BASE, state::GS_BASE).map_err(interp)?;

        let mut ir = FuncIr::new();
        let mut fallthrough = CODE;
        for _ in 0..4 {
            let mut insn = Instruction::default();
            decoder.decode_out(&mut insn);
            lifter.lift(&insn, &mut ir).map_err(OracleError::Lift)?;
            fallthrough = insn.next_ip();
        }
        let lifted_rip = match machine.run(&ir, CODE, fallthrough, FUEL).map_err(interp)? {
            Stop::Exit => fallthrough,
            Stop::Left(addr) => addr,
        };

        let mask = self.reg_mask();
        if emulated_rip & mask != lifted_rip & mask {
            return Err(OracleError::Diverged(Divergence {
                what: format!("rip после условного перехода на паре {lhs:#x}, {rhs:#x}"),
                state,
                emulated: u128::from(emulated_rip),
                lifted: u128::from(lifted_rip),
            }));
        }
        Ok(emulated_rip != fallthrough)
    }

    /// Свежий эмулятор с отображёнными страницами и загруженным кодом.
    fn engine(&self, code: &[u8]) -> Result<Engine<OwnedMemory>, OracleError> {
        let mode = if self.bits == 64 { EngineMode::Mode64 } else { EngineMode::Mode32 };
        let mut engine = Engine::new(mode);
        engine.memory.map(CODE, PAGE, Permission::ALL).map_err(emulate)?;
        engine.memory.map(DATA, PAGE, Permission::ALL).map_err(emulate)?;
        engine.memory.write(CODE, code).map_err(emulate)?;
        Ok(engine)
    }

    /// Собрать код и прогнать его на каждом начальном состоянии.
    ///
    /// Первое расхождение останавливает прогон: одного номера состояния
    /// достаточно, чтобы воспроизвести, а список из тридцати двух одинаковых
    /// строк ничего бы не добавил.
    fn run(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
        sabotage: Sabotage,
    ) -> Result<(), OracleError> {
        let mut asm = CodeAssembler::new(self.bits).map_err(OracleError::Assemble)?;
        build(&mut asm).map_err(OracleError::Assemble)?;
        let code = asm.assemble(CODE).map_err(OracleError::Assemble)?;

        for (i, st) in states().iter().enumerate() {
            self.run_state(&code, sabotage, i, st)?;
        }
        Ok(())
    }

    fn run_state(
        &mut self,
        code: &[u8],
        sabotage: Sabotage,
        index: usize,
        st: &State,
    ) -> Result<(), OracleError> {
        // ── Эталон: remu64 ───────────────────────────────────────────────
        let mut engine = self.engine(code)?;

        // Регистры, флаги, память — из состояния. RSP поверх состояния:
        // стек обязан лежать в отображённой странице.
        for (i, (_, remu, _)) in GP.iter().enumerate() {
            engine.reg_write(*remu, st.gp[i]);
        }
        engine.reg_write(RemuReg::RSP, STACK);
        // `IF` — в начальном RFLAGS эмулятора: `pushf` кладёт его константой
        // (`EFLAGS_FIXED`), и без него слово эмулятора разошлось бы со словом
        // лифтера в бите 9. Модель этот бит не хранит; ни одна инструкция
        // стадии его не читает, так что на остальные проверки он не влияет.
        engine.reg_write(RemuReg::RFLAGS, st.flags | state::IF);
        // Базы сегментов — вещь хоста, а не гостя: код их не грузит, их
        // задают снаружи, и обе стороны получают одни и те же.
        engine.set_fs_base(st.fs_base);
        engine.set_gs_base(st.gs_base);
        // Все шестнадцать и в 32-битном режиме тоже: хранилище у remu64 от
        // режима не зависит, а код в этом режиме до `xmm8..15` не дотянется
        // — и потому они обязаны остаться какими были, что сравнение ниже и
        // проверит.
        for (reg, value) in XMM.iter().zip(st.xmm) {
            engine.xmm_write(*reg, value);
        }
        engine.memory.write(DATA, &st.page).map_err(emulate)?;
        if let Some(control) = self.x87_control {
            engine.cpu.fpu.control_word = control;
        }

        run_engine(&mut engine, code, STATE_LIMIT, RunStop::Until)?;

        // ── Проверяемое: наш лифтер плюс интерпретатор ───────────────────
        //
        // Поднимаются ВСЕ собранные инструкции, а не первая. Эмулятор
        // исполняет всё тело до `until`, и подъём одной инструкции против
        // исполнения нескольких — не расхождение семантики, а рассинхрон
        // харнесса. Он обычно шумит, но при хвосте, не меняющем регистры,
        // выдаёт ложное согласие: обе стороны «сошлись», потому что вторая
        // сторона не доделала работу.
        let mut decoder = Decoder::with_ip(self.bits, code, CODE, DecoderOptions::NONE);
        let lifter = X86Lifter::new(self.bits);
        let mut ir = FuncIr::new();
        // Объединение по всей сборке, а не последняя инструкция: флаг,
        // оставленный неопределённым в середине, остаётся таким до конца,
        // если хвост его не переписал. Обратное — хвост переписал, а
        // проверка всё равно молчит — здесь возможно и принято: сборки
        // оракула кончаются проверяемой инструкцией, а не начинаются ею.
        let mut undefined = Flags::empty();
        while decoder.can_decode() {
            let mut insn = Instruction::default();
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                return Err(OracleError::Lift(LiftError::Unsupported("undecodable bytes".into())));
            }
            lifter.lift(&insn, &mut ir).map_err(OracleError::Lift)?;
            undefined |= undefined_flags(&insn);
        }

        // Интерпретатор: то же состояние, что и эмулятору. Из флагов —
        // семь, DF в том числе: его читают строковые, пишут `cld`/`std`, а
        // всё остальное обязано оставить его как было — и сравнение ниже
        // это с них спросит.
        let mut machine = Machine::new(regfile::REG_FILE_BYTES);
        machine.map(DATA, PAGE);
        if self.x87_control.is_some() {
            machine.set_intrinsics(eval::intrinsic);
        }
        for (i, (offset, _, _)) in GP.iter().enumerate() {
            machine.write(&Varnode::reg(*offset, 8), st.gp[i]).map_err(interp)?;
        }
        machine.write(&Varnode::reg(32, 8), STACK).map_err(interp)?;
        machine.write(&regfile::FS_BASE, st.fs_base).map_err(interp)?;
        machine.write(&regfile::GS_BASE, st.gs_base).map_err(interp)?;
        for (vn, bit) in [
            (regfile::CF, state::CF),
            (regfile::PF, state::PF),
            (regfile::AF, state::AF),
            (regfile::ZF, state::ZF),
            (regfile::SF, state::SF),
            (regfile::OF, state::OF),
            (regfile::DF, state::DF),
        ] {
            machine.write(&vn, u64::from(st.flags & bit != 0)).map_err(interp)?;
        }
        for (n, value) in st.xmm.iter().enumerate() {
            machine.write_wide(&regfile::xmm(n as u8), *value).map_err(interp)?;
        }
        for (i, byte) in st.page.iter().enumerate() {
            machine.write(&Varnode::ram(DATA + i as u64, 1), u64::from(*byte)).map_err(interp)?;
        }

        // Подменить один регистр после подъёма: сравнение обязано это
        // заметить, иначе оно ничего не сравнивает.
        match sabotage {
            Sabotage::None => {}
            Sabotage::Scalar => {
                machine.write(&Varnode::reg(0, 8), 0xDEAD_BEEF_DEAD_BEEF).map_err(interp)?;
            }
            Sabotage::Vector => {
                machine.write_wide(&regfile::xmm(0), 0xDEAD_BEEF).map_err(interp)?;
            }
        }

        // Через `run`, а не степпером: `rep` — цикл по адресу самой
        // инструкции, и крутить его обязан исполнитель. Одна дорожка на все
        // тесты, а не две. Уход наружу здесь — расхождение харнесса: сборки
        // `check` кончаются на `exit`, и переход мимо него — не семантика,
        // а ошибка сборки.
        let end = CODE + code.len() as u64;
        match machine.run(&ir, CODE, end, FUEL).map_err(interp)? {
            Stop::Exit => {}
            Stop::Left(addr) => {
                return Err(OracleError::Interpret(format!("переход наружу на {addr:#x}")));
            }
        }

        // ── Сравнение ────────────────────────────────────────────────────
        let mask = self.reg_mask();
        for (offset, remu, name) in GP {
            let emulated = engine.reg_read(*remu) & mask;
            let lifted = machine.read(&Varnode::reg(*offset, 8)).map_err(interp)? & mask;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: (*name).into(),
                    state: index,
                    emulated: u128::from(emulated),
                    lifted: u128::from(lifted),
                }));
            }
        }

        // Базы сегментов — тоже после исполнения, а не только до. Ни одна
        // инструкция стадии их не пишет, и потому обе стороны обязаны
        // отдать то, что получили; но «обязаны» без сравнения — слепое
        // пятно: подъём, промахнувшийся варнодом в `FS_BASE`, оракул не
        // заметил бы. У remu64 отдельного чтения базы нет — только
        // `set_*_base`, — но поле `cpu.segments.*.base` открыто, и читается
        // оно же, что писалось. Без маски: база — линейный адрес, и в
        // 32-битном режиме она просто помещается в младшие биты.
        for (vn, emulated, name) in [
            (regfile::FS_BASE, engine.cpu.segments.fs.base, "fs_base"),
            (regfile::GS_BASE, engine.cpu.segments.gs.base, "gs_base"),
        ] {
            let lifted = machine.read(&vn).map_err(interp)?;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: name.into(),
                    state: index,
                    emulated: u128::from(emulated),
                    lifted: u128::from(lifted),
                }));
            }
        }

        // Векторные — целиком, без маски: у xmm нет «значащих битов режима»,
        // все сто двадцать восемь определены в обоих.
        for (n, remu) in XMM.iter().enumerate() {
            let emulated = engine.xmm_read(*remu);
            let lifted = machine.read_wide(&regfile::xmm(n as u8)).map_err(interp)?;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: format!("xmm{n}"),
                    state: index,
                    emulated,
                    lifted,
                }));
            }
        }

        let emulated_flags = engine.flags_read();
        for (vn, bit, name) in [
            (regfile::CF, Flags::CF, "CF"),
            (regfile::PF, Flags::PF, "PF"),
            (regfile::AF, Flags::AF, "AF"),
            (regfile::ZF, Flags::ZF, "ZF"),
            (regfile::SF, Flags::SF, "SF"),
            (regfile::OF, Flags::OF, "OF"),
            (regfile::DF, Flags::DF, "DF"),
        ] {
            if undefined.contains(bit) {
                continue;
            }
            let emulated = u64::from(emulated_flags.contains(bit));
            let lifted = machine.read(&vn).map_err(interp)?;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: name.into(),
                    state: index,
                    emulated: u128::from(emulated),
                    lifted: u128::from(lifted),
                }));
            }
        }

        // Страница данных целиком.
        //
        // Без этого всё, чей единственный след — запись в память, оракулом не
        // проверялось вовсе: `mov [rsp+8], rcx` подтверждал только, что RSP
        // не сдвинулся, а тест, названный «call кладёт на стек адрес
        // возврата», не мог посмотреть, что именно там оказалось. Проверка
        // стоит четыре тысячи сравнений на тест — доли миллисекунды — и
        // первым же запуском нашла `push rsp`, который клал уже сдвинутый
        // указатель вместо прежнего.
        //
        // Сравнивается вся страница, а не тронутые адреса: лишняя запись мимо
        // цели — такое же расхождение, как отсутствующая, и перечислять
        // заранее, куда инструкции позволено писать, значило бы проверять
        // список вместо памяти.
        let mut emulated_page = vec![0u8; PAGE];
        engine.memory.read(DATA, &mut emulated_page).map_err(emulate)?;
        for (i, expected) in emulated_page.iter().enumerate() {
            let at = DATA + i as u64;
            let lifted = machine.read(&Varnode::ram(at, 1)).map_err(interp)?;
            if u64::from(*expected) != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: format!("память по {at:#x}"),
                    state: index,
                    emulated: u128::from(*expected),
                    lifted: u128::from(lifted),
                }));
            }
        }

        Ok(())
    }
}
