//! Харнесс оракула 2 на синтетике: собрать функцию ассемблером, поднять,
//! построить SSA, применить проходы — и на каждом из 32 состояний сравнить
//! исполнение Low и SSA. Само сравнение — `vect_analysis::oracle2`, одно на
//! харнесс и ворота-корпус `ssa-census`.

#![allow(dead_code)]

// Те же 32 состояния, что у оракула 1: расхождение воспроизводится по
// номеру состояния тем же генератором.
pub use vect_vir_interp::states as state;

use iced_x86::BlockEncoderOptions;
use iced_x86::code_asm::{CodeAssembler, CodeLabel, IcedError};
use state::states;
use vect_analysis::oracle2::{ImageMap, Outcome, compare_one};
use vect_analysis::{CodeSource, build_ssa, lift_function, recover_cfg};
use vect_disasm::Disassembler;
use vect_ir::ImageHashMap;
use vect_ir::SsaFunc;
use vect_lift::x86::X86Lifter;
use vect_vir_interp::Stop;

/// Куда кладётся код под проверкой — как у оракула 1.
pub const CODE: u64 = 0x1_0000;

/// Как согласились стороны на одном состоянии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Agreement {
    /// Обе исполнились до одной и той же остановки, состояние совпало.
    Same(Stop),
    /// Обе отказали одной и той же ошибкой, и оверлеи памяти до отказа
    /// совпали (`Outcome::SameError`): до места отказа функция проверена
    /// по памяти, после него — ничем.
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
    fn bytes_at(&self, addr: u64, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| std::borrow::Cow::Borrowed(&self.bytes[off..end]))
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

pub struct Oracle2 {
    bits: u32,
    /// Память образа под страницей `DATA`: синтетике обычно не нужна.
    image: Option<ImageMap>,
}

impl Oracle2 {
    pub fn new(bits: u32) -> Self {
        Self { bits, image: None }
    }

    /// Тот же оракул, но обе машины видят `image`.
    pub fn with_image(self, image: ImageMap) -> Self {
        Self { image: Some(image), ..self }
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
        // Синтетика вызываемых не имеет: таблица снятий пуста.
        let purges = ImageHashMap::default();
        for (i, st) in states().iter().enumerate() {
            out.push(
                match compare_one(&lifted, &ssa, self.bits, st, self.image.as_ref(), &purges) {
                    Outcome::Same(stop) => Agreement::Same(stop),
                    Outcome::SameError(e) => Agreement::SameError(e),
                    Outcome::Diverged { what, low, ssa } => {
                        return Err(Divergence2 { what, state: i, low, ssa });
                    }
                },
            );
        }
        Ok(out)
    }
}
