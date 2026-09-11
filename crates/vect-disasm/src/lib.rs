//! Дизассемблер: единственное место в VectRE, кроме `vect-lift`, которое знает,
//! что существует x86.
//!
//! Отдельно от лифтера намеренно. Листинг, поиск сигнатур и SimHash по опкодам
//! нужны без лифтинга; и это ровно та граница, на которой после слияния
//! пристыкуется remu64, декодирующий тем же `iced-x86 1.21`.

#![forbid(unsafe_code)]

use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, NasmFormatter};

#[derive(Debug, thiserror::Error)]
pub enum DisasmError {
    #[error("unsupported bitness {0}: expected 16, 32 or 64")]
    UnsupportedBitness(u32),
}

/// Что инструкция делает с потоком управления.
///
/// Огрублённая проекция `iced_x86::FlowControl`: восстановлению CFG важно
/// различать «есть ли статически известная цель» и «продолжается ли поток
/// дальше», а не полный список причин.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Поток продолжается на следующей инструкции.
    Next,
    /// Безусловный переход по известному адресу.
    Jump,
    /// Условный переход: поток идёт и на цель, и на следующую инструкцию.
    CondJump,
    /// Вызов по известному адресу; поток возвращается на следующую инструкцию.
    Call,
    /// Возврат: поток обрывается.
    Return,
    /// Переход по вычисляемому адресу — цель статически неизвестна.
    IndirectJump,
    /// Вызов по вычисляемому адресу.
    IndirectCall,
    /// Байты не образуют инструкции.
    Invalid,
}

impl Flow {
    /// Продолжается ли поток на следующей инструкции.
    pub fn falls_through(self) -> bool {
        matches!(self, Flow::Next | Flow::CondJump | Flow::Call | Flow::IndirectCall)
    }

    /// Заканчивает ли эта инструкция базовый блок.
    pub fn terminates_block(self) -> bool {
        !matches!(self, Flow::Next | Flow::Call | Flow::IndirectCall)
    }
}

/// Одна декодированная инструкция в том виде, в каком её потребляет анализ.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub addr: u64,
    pub len: u8,
    pub flow: Flow,
    /// Статически известная цель перехода или вызова.
    pub target: Option<u64>,
    /// Текст в синтаксисе NASM — для листинга и сообщений.
    pub text: String,
}

impl Decoded {
    /// Адрес следующей инструкции.
    ///
    /// `saturating`, а не `+`: адрес приходит из образа, чья база не
    /// ограничена ничем, и инструкция у самого потолка адресного пространства
    /// иначе роняет нас переполнением. Насыщение здесь — верный ответ: за
    /// `u64::MAX` следующей инструкции нет, и вызывающий отбросит этот адрес
    /// как неисполняемый. Вызывающие обязаны считать `next_addr() <= addr`
    /// концом обхода — см. `recover_cfg`.
    pub fn next_addr(&self) -> u64 {
        self.addr.saturating_add(u64::from(self.len))
    }
}

pub struct Disassembler {
    bits: u32,
}

impl Disassembler {
    pub fn new(bits: u32) -> Result<Self, DisasmError> {
        match bits {
            16 | 32 | 64 => Ok(Self { bits }),
            other => Err(DisasmError::UnsupportedBitness(other)),
        }
    }

    /// Наибольшая длина инструкции в байтах.
    ///
    /// Живёт здесь, потому что это факт об архитектуре, а `vect-analysis`
    /// о ней знать не должен: обходу нужно лишь «сколько байт максимум может
    /// занять одна инструкция».
    pub fn max_insn_len(&self) -> usize {
        15
    }

    /// Декодировать одну инструкцию из начала `bytes`, считая, что она лежит по
    /// адресу `addr`.
    ///
    /// Никогда не отказывает: нерасшифруемые байты возвращаются как
    /// [`Flow::Invalid`] с ненулевой длиной. Отказ здесь заставил бы каждого
    /// вызывающего решать, на сколько сдвинуться, а решение везде одно.
    pub fn decode_at(&self, bytes: &[u8], addr: u64) -> Decoded {
        if bytes.is_empty() {
            return Decoded {
                addr,
                len: 1,
                flow: Flow::Invalid,
                target: None,
                text: "(no bytes)".into(),
            };
        }

        let mut decoder = Decoder::with_ip(self.bits, bytes, addr, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);

        if insn.is_invalid() {
            return Decoded {
                addr,
                len: 1,
                flow: Flow::Invalid,
                target: None,
                text: "(bad)".into(),
            };
        }

        let flow = match insn.flow_control() {
            FlowControl::Next => Flow::Next,
            FlowControl::UnconditionalBranch => Flow::Jump,
            FlowControl::ConditionalBranch => Flow::CondJump,
            FlowControl::Call => Flow::Call,
            FlowControl::Return => Flow::Return,
            FlowControl::IndirectBranch => Flow::IndirectJump,
            FlowControl::IndirectCall => Flow::IndirectCall,
            // Прерывание, `xbegin` и исключение обрывают линейный поток так, что
            // статически продолжить его нечем. Для восстановления CFG это то же
            // самое, что косвенный переход без известной цели.
            FlowControl::Interrupt | FlowControl::XbeginXabortXend | FlowControl::Exception => {
                Flow::IndirectJump
            }
        };

        // Строковая с `rep`/`repe`/`repne` — цикл в одной инструкции: RIP
        // стоит на ней, пока счётчик не обнулится, и прерывание возобновляет
        // её с того же адреса. Для графа это условный переход с целью в
        // себя и проваливанием дальше — ровно `CondJump`, нового варианта не
        // нужно. Оба признака сразу: `pause`, `endbr64`, `rep ret` несут тот
        // же байт `f3` и не циклы. `f2` на `stos`/`movs`/`lods` процессор
        // трактует как `rep` — и здесь так же. `ins`/`outs` — тоже строковые
        // и тоже петля; лифтер им откажет, граф о них скажет правду.
        let repeats =
            (insn.has_rep_prefix() || insn.has_repne_prefix()) && insn.is_string_instruction();
        let (flow, target) = if repeats {
            (Flow::CondJump, Some(addr))
        } else {
            let target = matches!(flow, Flow::Jump | Flow::CondJump | Flow::Call)
                .then(|| insn.near_branch_target())
                .filter(|&t| t != 0);
            (flow, target)
        };

        let mut text = String::new();
        NasmFormatter::new().format(&insn, &mut text);

        Decoded { addr, len: insn.len() as u8, flow, target, text }
    }
}
