//! Сравнение оракула 2: одна функция, два исполнителя — Low через
//! `Machine::run`, SSA через `Machine::run_ssa`, — одно начальное состояние,
//! сравнение всего, кроме флагов (спек §7.2).
//!
//! Флаги не сравниваются сознательно: по ABI они мертвы на выходе, и DCE их
//! не сохраняет. Всё остальное — `Stop` вместе с адресом ухода, общие
//! регистры по маске режима, xmm, страница целиком — обязано совпасть
//! побайтно.
//!
//! Одно сравнение на двоих: харнесс синтетики (`tests/oracle2/mod.rs`
//! этого крейта) и ворота-корпус `vectre ssa-census` в `vect-cli` зовут
//! [`compare_one`] — а не держат по копии, которые разошлись бы первой же
//! правкой. Лежит здесь, а не в `vect-vir-interp`, потому что состояние
//! кладётся в машину по раскладке регистрового файла x86 (`vect-lift`),
//! а исполнитель о ней не знает — и знать не должен.

use vect_ir::{SsaFunc, Varnode};
use vect_lift::x86::regfile;
use vect_vir_interp::states::{self, DATA, PAGE, State};
use vect_vir_interp::{InterpError, Machine, Stop};

use crate::LiftedFunc;

/// Стек внутри отображённой страницы: `push`, `call` и `ret` законны.
pub const STACK: u64 = DATA + 0x800;
/// Топливо на одно исполнение. Циклы тестов — до 64 витков по десяткам
/// операций; запас многократный, а `rep` со случайным счётчиком тест
/// обязан ограничить сам. Функция настоящего образа с циклом по случайному
/// счётчику его исчерпает — на обеих сторонах, и это согласие по отказу, а
/// не расхождение.
pub const FUEL: usize = 200_000;

/// Как согласились стороны на одном состоянии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Обе исполнились до одной и той же остановки, состояние совпало.
    Same(Stop),
    /// Обе отказали одной и той же ошибкой — согласие по отказу: функция
    /// проверена только до места отказа.
    SameError(String),
    /// Разошлись: что именно (`исход`, имя регистра, `xmmN`, `память
    /// [адрес]`) и значения обеих сторон — уже напечатанные.
    Diverged { what: String, low: String, ssa: String },
}

/// Машина в начальном состоянии `st` — как у оракула 1, без эмулятора:
/// общие регистры, `rsp` на [`STACK`], базы сегментов, флаги, xmm, страница.
pub fn seed_machine(st: &State) -> Machine {
    let mut m = Machine::new(regfile::REG_FILE_BYTES);
    m.map(DATA, PAGE);
    for (i, value) in st.gp.iter().enumerate() {
        m.write(&Varnode::reg(i as u64 * 8, 8), *value).expect("gp");
    }
    m.write(&Varnode::reg(32, 8), STACK).expect("rsp");
    m.write(&regfile::FS_BASE, st.fs_base).expect("fs");
    m.write(&regfile::GS_BASE, st.gs_base).expect("gs");
    for (vn, bit) in [
        (regfile::CF, states::CF),
        (regfile::PF, states::PF),
        (regfile::AF, states::AF),
        (regfile::ZF, states::ZF),
        (regfile::SF, states::SF),
        (regfile::OF, states::OF),
        (regfile::DF, states::DF),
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

/// Одно состояние в две машины: `run` по Low, `run_ssa` по SSA, обе от
/// `lifted.entry` до `lifted.end` с топливом [`FUEL`]; затем `Stop`, 16
/// общих регистров по маске режима (`bits`), 16 xmm и страница.
pub fn compare_one(lifted: &LiftedFunc, ssa: &SsaFunc, bits: u32, st: &State) -> Outcome {
    let mut m_low = seed_machine(st);
    let mut m_ssa = seed_machine(st);
    let low = m_low.run(&lifted.ir, lifted.entry, lifted.end, FUEL);
    let ssa_stop = m_ssa.run_ssa(ssa, lifted.entry, lifted.end, FUEL);

    let stop = match (&low, &ssa_stop) {
        (Ok(a), Ok(b)) if a == b => *a,
        (Err(a), Err(b)) if a.to_string() == b.to_string() => {
            return Outcome::SameError(a.to_string());
        }
        _ => {
            return Outcome::Diverged {
                what: "исход".into(),
                low: outcome(&low),
                ssa: outcome(&ssa_stop),
            };
        }
    };

    let diverge = |what: String, low: u128, ssa: u128| Outcome::Diverged {
        what,
        low: format!("{low:#x}"),
        ssa: format!("{ssa:#x}"),
    };
    let mask = if bits == 64 { u64::MAX } else { 0xFFFF_FFFF };
    for (i, name) in GP_NAMES.iter().enumerate() {
        let vn = Varnode::reg(i as u64 * 8, 8);
        let a = m_low.read(&vn).expect("gp") & mask;
        let b = m_ssa.read(&vn).expect("gp") & mask;
        if a != b {
            return diverge((*name).into(), u128::from(a), u128::from(b));
        }
    }
    for n in 0..16u8 {
        let a = m_low.read_wide(&regfile::xmm(n)).expect("xmm");
        let b = m_ssa.read_wide(&regfile::xmm(n)).expect("xmm");
        if a != b {
            return diverge(format!("xmm{n}"), a, b);
        }
    }
    for i in 0..PAGE as u64 {
        let at = DATA + i;
        let a = m_low.read(&Varnode::ram(at, 1)).expect("page");
        let b = m_ssa.read(&Varnode::ram(at, 1)).expect("page");
        if a != b {
            return diverge(format!("память [{at:#x}]"), u128::from(a), u128::from(b));
        }
    }
    Outcome::Same(stop)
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
