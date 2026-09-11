//! Дифференциальный оракул: поднятая семантика против настоящей.
//!
//! remu64 прошёл дифференциальную проверку против настоящего исполнения на
//! хосте, поэтому сравнение с ним — не «две мои реализации согласны друг с
//! другом», а «моя согласна с железом через посредника, который согласен с
//! железом».

#![allow(dead_code)]

use iced_x86::code_asm::{CodeAssembler, IcedError};
use iced_x86::{Decoder, DecoderOptions, Instruction};
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, Permission, Register as RemuReg};
use vect_ir::{FuncIr, Varnode};
use vect_lift::x86::{X86Lifter, regfile};
use vect_lift::{LiftError, Lifter};
use vect_vir_interp::Machine;

/// Куда кладётся код под проверкой.
const CODE: u64 = 0x1_0000;
/// Страница, которую оба исполнителя видят как записываемую память.
const DATA: u64 = 0x2_0000;
const PAGE: usize = 0x1000;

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

/// Начальные значения регистров.
///
/// Не случайные и не нули: узоры, в которых каждый байт различим, так что
/// перепутанная ширина или смещение видны в разнице, а не прячутся в нулях.
fn seed(i: usize) -> u64 {
    0x0102_0304_0506_0700u64.wrapping_add((i as u64) << 4).rotate_left((i as u32) % 17)
}

/// Чем разошлись исполнители.
#[derive(Debug)]
pub struct Divergence {
    pub what: String,
    pub emulated: u64,
    pub lifted: u64,
}

impl std::fmt::Display for Divergence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: эмулятор {:#x}, лифтер {:#x}", self.what, self.emulated, self.lifted)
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

pub struct Oracle {
    bits: u32,
}

impl Oracle {
    pub fn new(bits: u32) -> Self {
        Self { bits }
    }

    /// Маска значащих битов регистра в текущем режиме.
    ///
    /// Флагов это не касается: они однобитные и определены в обоих режимах.
    fn reg_mask(&self) -> u64 {
        if self.bits == 64 { u64::MAX } else { 0xFFFF_FFFF }
    }

    /// Собрать инструкцию, исполнить её обоими способами и сравнить.
    pub fn check(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Result<(), OracleError> {
        self.run(build, false)
    }

    /// То же, но подъём намеренно испорчен.
    ///
    /// Существует ради одного теста: ворота, неспособные упасть, — не ворота.
    pub fn check_against_wrong_lift(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Result<(), OracleError> {
        self.run(build, true)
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
    pub fn check_branch(
        &mut self,
        lhs: u64,
        rhs: u64,
        build: impl FnOnce(
            &mut CodeAssembler,
            &mut iced_x86::code_asm::CodeLabel,
        ) -> Result<(), IcedError>,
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
        let mode = if self.bits == 64 { EngineMode::Mode64 } else { EngineMode::Mode32 };
        let mut engine = Engine::new(mode);
        engine
            .memory
            .map(CODE, PAGE, Permission::ALL)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;
        engine
            .memory
            .map(DATA, PAGE, Permission::ALL)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;
        engine.memory.write(CODE, &code).map_err(|e| OracleError::Emulate(e.to_string()))?;
        engine.reg_write(RemuReg::RSP, DATA + 0x800);

        // Три инструкции подготовки, затем переход: останавливаемся сразу
        // после него и читаем RIP.
        engine
            .emu_start(CODE, CODE + code.len() as u64, 0, 4)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;
        let emulated_rip = engine.reg_read(RemuReg::RIP);

        // Лифтер: поднять те же четыре инструкции и исполнить их.
        let mut decoder = Decoder::with_ip(self.bits, &code, CODE, DecoderOptions::NONE);
        let lifter = X86Lifter::new(self.bits);
        let mut machine = Machine::new(regfile::REG_FILE_BYTES);
        machine.map(DATA, PAGE);
        machine
            .write(&Varnode::reg(32, 8), DATA + 0x800)
            .map_err(|e| OracleError::Interpret(e.to_string()))?;

        let mut fallthrough = CODE;
        for _ in 0..4 {
            let mut insn = Instruction::default();
            decoder.decode_out(&mut insn);
            let mut ir = FuncIr::new();
            lifter.lift(&insn, &mut ir).map_err(OracleError::Lift)?;
            machine.clear_branch();
            for (_, op) in ir.ops() {
                machine.step_op(op).map_err(|e| OracleError::Interpret(e.to_string()))?;
            }
            fallthrough = insn.next_ip();
        }
        let lifted_rip = machine.taken_branch().unwrap_or(fallthrough);

        let mask = self.reg_mask();
        if emulated_rip & mask != lifted_rip & mask {
            return Err(OracleError::Diverged(Divergence {
                what: "rip после условного перехода".into(),
                emulated: emulated_rip,
                lifted: lifted_rip,
            }));
        }
        Ok(emulated_rip != fallthrough)
    }

    fn run(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
        sabotage: bool,
    ) -> Result<(), OracleError> {
        let mut asm = CodeAssembler::new(self.bits).map_err(OracleError::Assemble)?;
        build(&mut asm).map_err(OracleError::Assemble)?;
        let code = asm.assemble(CODE).map_err(OracleError::Assemble)?;

        // ── Эталон: remu64 ───────────────────────────────────────────────
        let mode = if self.bits == 64 { EngineMode::Mode64 } else { EngineMode::Mode32 };
        let mut engine = Engine::new(mode);
        engine
            .memory
            .map(CODE, PAGE, Permission::ALL)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;
        engine
            .memory
            .map(DATA, PAGE, Permission::ALL)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;
        engine.memory.write(CODE, &code).map_err(|e| OracleError::Emulate(e.to_string()))?;

        for (i, (_, remu, _)) in GP.iter().enumerate() {
            engine.reg_write(*remu, seed(i));
        }
        // Стек внутри отображённой страницы, чтобы push и pop были законны.
        engine.reg_write(RemuReg::RSP, DATA + 0x800);

        engine
            .emu_start(CODE, CODE + code.len() as u64, 0, 0)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;

        // ── Проверяемое: наш лифтер плюс интерпретатор ───────────────────
        //
        // Поднимаются ВСЕ собранные инструкции, а не первая. Эмулятор
        // исполняет всё тело до `until`, и подъём одной инструкции против
        // исполнения нескольких — не расхождение семантики, а рассинхрон
        // харнесса. Он обычно шумит, но при хвосте, не меняющем регистры,
        // выдаёт ложное согласие: обе стороны «сошлись», потому что вторая
        // сторона не доделала работу.
        let mut decoder = Decoder::with_ip(self.bits, &code, CODE, DecoderOptions::NONE);
        let lifter = X86Lifter::new(self.bits);
        let mut ir = FuncIr::new();
        while decoder.can_decode() {
            let mut insn = Instruction::default();
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                return Err(OracleError::Lift(LiftError::Unsupported("undecodable bytes".into())));
            }
            lifter.lift(&insn, &mut ir).map_err(OracleError::Lift)?;
        }

        let mut machine = Machine::new(regfile::REG_FILE_BYTES);
        machine.map(DATA, PAGE);
        for (i, (offset, _, _)) in GP.iter().enumerate() {
            machine
                .write(&Varnode::reg(*offset, 8), seed(i))
                .map_err(|e| OracleError::Interpret(e.to_string()))?;
        }
        machine
            .write(&Varnode::reg(32, 8), DATA + 0x800)
            .map_err(|e| OracleError::Interpret(e.to_string()))?;

        if sabotage {
            // Подменить один регистр после подъёма: сравнение обязано это
            // заметить, иначе оно ничего не сравнивает.
            machine
                .write(&Varnode::reg(0, 8), 0xDEAD_BEEF_DEAD_BEEF)
                .map_err(|e| OracleError::Interpret(e.to_string()))?;
        }

        for (_, op) in ir.ops() {
            machine.step_op(op).map_err(|e| OracleError::Interpret(e.to_string()))?;
        }

        // ── Сравнение ────────────────────────────────────────────────────
        let mask = self.reg_mask();
        for (offset, remu, name) in GP {
            let emulated = engine.reg_read(*remu) & mask;
            let lifted = machine
                .read(&Varnode::reg(*offset, 8))
                .map_err(|e| OracleError::Interpret(e.to_string()))?
                & mask;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: (*name).into(),
                    emulated,
                    lifted,
                }));
            }
        }

        use remu64::Flags;
        let emulated_flags = engine.flags_read();
        for (vn, bit, name) in [
            (regfile::CF, Flags::CF, "CF"),
            (regfile::PF, Flags::PF, "PF"),
            (regfile::AF, Flags::AF, "AF"),
            (regfile::ZF, Flags::ZF, "ZF"),
            (regfile::SF, Flags::SF, "SF"),
            (regfile::OF, Flags::OF, "OF"),
        ] {
            let emulated = u64::from(emulated_flags.contains(bit));
            let lifted = machine.read(&vn).map_err(|e| OracleError::Interpret(e.to_string()))?;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: name.into(),
                    emulated,
                    lifted,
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
        engine
            .memory
            .read(DATA, &mut emulated_page)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;
        for (i, expected) in emulated_page.iter().enumerate() {
            let at = DATA + i as u64;
            let lifted = machine
                .read(&Varnode::ram(at, 1))
                .map_err(|e| OracleError::Interpret(e.to_string()))?;
            if u64::from(*expected) != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: format!("память по {at:#x}"),
                    emulated: u64::from(*expected),
                    lifted,
                }));
            }
        }

        Ok(())
    }
}
