//! Оракул 2: одна функция, два исполнителя — Low через `Machine::run`,
//! SSA через `Machine::run_ssa`, — одно начальное состояние, сравнение всего,
//! кроме флагов (спек §7.2).
//!
//! Флаги не сравниваются сознательно: по ABI они мертвы на выходе, и DCE
//! (задача 6) их не сохранит. Всё остальное — `Stop` вместе с адресом ухода,
//! общие регистры, xmm, страница целиком — обязано совпасть побайтно.

#![allow(dead_code)]

// Те же 32 состояния, что у оракула 1: расхождение воспроизводится по
// номеру состояния тем же генератором.
pub use vect_vir_interp::states as state;

use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::{CodeAssembler, CodeLabel, IcedError};
use state::{DATA, PAGE, State, states};
use vect_analysis::{CodeSource, build_ssa, lift_function, recover_cfg};
use vect_disasm::Disassembler;
use vect_ir::{SsaFunc, Varnode};
use vect_lift::x86::{X86Lifter, regfile};
use vect_vir_interp::{InterpError, Machine, Stop};

/// Куда кладётся код под проверкой — как у оракула 1.
pub const CODE: u64 = 0x1_0000;
/// Стек внутри отображённой страницы: `push`, `call` и `ret` законны.
const STACK: u64 = DATA + 0x800;
/// Топливо на одно исполнение. Циклы тестов — до 64 витков по десяткам
/// операций; запас многократный, а `rep` со случайным счётчиком тест обязан
/// ограничить сам.
pub const FUEL: usize = 200_000;

/// Как согласились стороны на одном состоянии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Agreement {
    /// Обе исполнились до одной и той же остановки, состояние совпало.
    Same(Stop),
    /// Обе отказали одной и той же ошибкой — согласие по отказу: функция
    /// проверена только до места отказа.
    SameError(String),
}

/// Чем разошлись исполнители.
#[derive(Debug)]
pub struct Divergence2 {
    pub what: String,
    /// Номер начального состояния из `state::states()`.
    pub state: usize,
    pub low: String,
    pub ssa: String,
}

impl std::fmt::Display for Divergence2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (состояние #{}): Low {}, SSA {}", self.what, self.state, self.low, self.ssa)
    }
}

/// Простейший источник кода: один срез, лежащий по фиксированному адресу.
struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| &self.bytes[off..end])
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

pub struct Oracle2 {
    bits: u32,
}

impl Oracle2 {
    pub fn new(bits: u32) -> Self {
        Self { bits }
    }

    /// Маска значащих битов общего регистра в текущем режиме.
    fn reg_mask(&self) -> u64 {
        if self.bits == 64 { u64::MAX } else { 0xFFFF_FFFF }
    }

    /// Собрать функцию, поднять, построить SSA, применить `passes`, и на
    /// каждом состоянии исполнить обеими дорожками и сравнить.
    ///
    /// Что `passes` возвращает, харнесс не читает: `run_passes` отдаёт карту
    /// перенумерации DCE, а `none` — ничего, и годятся оба.
    ///
    /// Ошибки сборки харнесса — ассемблер, отказ лифтера, отказ построителя —
    /// это паника: они не «расхождение», а сломанный тест.
    pub fn check<R>(
        &self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
        passes: impl FnOnce(&mut SsaFunc) -> R,
    ) -> Result<Vec<Agreement>, Divergence2> {
        let mut asm = CodeAssembler::new(self.bits).expect("assembler");
        build(&mut asm).expect("assembles");
        let code = Slice { base: CODE, bytes: asm.assemble(CODE).expect("encodes") };
        self.check_code(code, None, passes)
    }

    /// То же, но функция кончается на метке, которую вернул `build`, — как
    /// `recover_cfg` с границей из `.pdata`: байты за меткой есть, но
    /// функции не принадлежат, и проваливание на них уводит наружу без
    /// дуги в CFG.
    pub fn check_bounded<R>(
        &self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<CodeLabel, IcedError>,
        passes: impl FnOnce(&mut SsaFunc) -> R,
    ) -> Result<Vec<Agreement>, Divergence2> {
        let mut asm = CodeAssembler::new(self.bits).expect("assembler");
        let end = build(&mut asm).expect("assembles");
        let result = asm
            .assemble_options(CODE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .expect("encodes");
        let limit = result.label_ip(&end).expect("метка конца поставлена");
        let code = Slice { base: CODE, bytes: result.inner.code_buffer };
        self.check_code(code, Some(limit), passes)
    }

    fn check_code<R>(
        &self,
        code: Slice,
        limit: Option<u64>,
        passes: impl FnOnce(&mut SsaFunc) -> R,
    ) -> Result<Vec<Agreement>, Divergence2> {
        let dis = Disassembler::new(self.bits).expect("valid bitness");
        let lifter = X86Lifter::new(self.bits);
        let cfg = recover_cfg(&code, &dis, CODE, limit);
        let lifted = lift_function(&code, &dis, &cfg, &lifter);
        if let Some(r) = lifted.refused.first() {
            panic!("лифтер отказал на {:#x}: {}", r.addr, r.error);
        }
        let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout()).expect("builds SSA");
        passes(&mut ssa);

        let mut out = Vec::with_capacity(state::STATES);
        for (i, st) in states().iter().enumerate() {
            let mut m_low = self.seed(st);
            let mut m_ssa = self.seed(st);
            let low = m_low.run(&lifted.ir, lifted.entry, lifted.end, FUEL);
            let ssa_stop = m_ssa.run_ssa(&ssa, lifted.entry, lifted.end, FUEL);
            out.push(self.compare(i, low, ssa_stop, &m_low, &m_ssa)?);
        }
        Ok(out)
    }

    /// Машина в начальном состоянии — как у оракула 1, без эмулятора.
    fn seed(&self, st: &State) -> Machine {
        let mut m = Machine::new(regfile::REG_FILE_BYTES);
        m.map(DATA, PAGE);
        for (i, value) in st.gp.iter().enumerate() {
            m.write(&Varnode::reg(i as u64 * 8, 8), *value).expect("gp");
        }
        m.write(&Varnode::reg(32, 8), STACK).expect("rsp");
        m.write(&regfile::FS_BASE, st.fs_base).expect("fs");
        m.write(&regfile::GS_BASE, st.gs_base).expect("gs");
        for (vn, bit) in [
            (regfile::CF, state::CF),
            (regfile::PF, state::PF),
            (regfile::AF, state::AF),
            (regfile::ZF, state::ZF),
            (regfile::SF, state::SF),
            (regfile::OF, state::OF),
            (regfile::DF, state::DF),
        ] {
            m.write(&vn, u64::from(st.flags & bit != 0)).expect("flag");
        }
        for (n, value) in st.xmm.iter().enumerate() {
            m.write_wide(&regfile::xmm(n as u8), *value).expect("xmm");
        }
        for (i, byte) in st.page.iter().enumerate() {
            m.write(&Varnode::ram(DATA + i as u64, 1), u64::from(*byte)).expect("page");
        }
        m
    }

    fn compare(
        &self,
        state: usize,
        low: Result<Stop, InterpError>,
        ssa: Result<Stop, InterpError>,
        m_low: &Machine,
        m_ssa: &Machine,
    ) -> Result<Agreement, Divergence2> {
        let stop = match (low, ssa) {
            (Ok(a), Ok(b)) if a == b => a,
            (Err(a), Err(b)) if a.to_string() == b.to_string() => {
                return Ok(Agreement::SameError(a.to_string()));
            }
            (low, ssa) => {
                return Err(Divergence2 {
                    what: "исход".into(),
                    state,
                    low: outcome(&low),
                    ssa: outcome(&ssa),
                });
            }
        };

        let diverge = |what: String, low: u128, ssa: u128| Divergence2 {
            what,
            state,
            low: format!("{low:#x}"),
            ssa: format!("{ssa:#x}"),
        };
        let mask = self.reg_mask();
        for (i, name) in GP_NAMES.iter().enumerate() {
            let vn = Varnode::reg(i as u64 * 8, 8);
            let a = m_low.read(&vn).expect("gp") & mask;
            let b = m_ssa.read(&vn).expect("gp") & mask;
            if a != b {
                return Err(diverge((*name).into(), u128::from(a), u128::from(b)));
            }
        }
        for n in 0..16u8 {
            let a = m_low.read_wide(&regfile::xmm(n)).expect("xmm");
            let b = m_ssa.read_wide(&regfile::xmm(n)).expect("xmm");
            if a != b {
                return Err(diverge(format!("xmm{n}"), a, b));
            }
        }
        for i in 0..PAGE as u64 {
            let at = DATA + i;
            let a = m_low.read(&Varnode::ram(at, 1)).expect("page");
            let b = m_ssa.read(&Varnode::ram(at, 1)).expect("page");
            if a != b {
                return Err(diverge(format!("память [{at:#x}]"), u128::from(a), u128::from(b)));
            }
        }
        Ok(Agreement::Same(stop))
    }
}

/// Общие регистры в порядке регистрового файла (`n * 8`).
const GP_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

fn outcome(r: &Result<Stop, InterpError>) -> String {
    match r {
        Ok(stop) => format!("{stop:?}"),
        Err(e) => format!("ошибка «{e}»"),
    }
}
