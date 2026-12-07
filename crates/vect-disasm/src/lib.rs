//! Дизассемблер: единственное место в VectRE, кроме `vect-lift`, которое знает,
//! что существует x86.
//!
//! Отдельно от лифтера намеренно. Листинг, поиск сигнатур и SimHash по опкодам
//! нужны без лифтинга; и это ровно та граница, на которой после слияния
//! пристыкуется remu64, декодирующий тем же `iced-x86 1.21`.

#![forbid(unsafe_code)]

mod mem_operand;
mod table_range;

pub use mem_operand::{MemAccess, MemBase, MemOperand};
pub use table_range::{
    GuardedRemap, GuardedRvaTable, GuardedTable, MAX_BETWEEN as TABLE_GUARD_MAX_BETWEEN,
};

use iced_x86::{
    Decoder, DecoderError, DecoderOptions, FlowControl, Formatter, FormatterOutput,
    FormatterTextKind, Instruction, Mnemonic, NasmFormatter, OpKind, Register,
};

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
    /// Ловушка: `int3`, `int1`, `int n`, `into`, `ud0`/`ud1`/`ud2` — поток
    /// обрывается, и цели нет ни статической, ни вычисляемой (ANA-3). Раньше
    /// шли как [`Flow::IndirectJump`], и восстановление CFG искало у них
    /// таблицу переходов.
    Trap,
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

/// Класс фрагмента текста инструкции — проекция `iced_x86::FormatterTextKind`
/// на то, что различает листинг: мнемоника, регистр, число, адрес перехода
/// или вызова, ключевое слово (`short`, `qword ptr`), знак операции,
/// пунктуация. Чего здесь нет из iced: `Decorator` (`{sae}`, `{k1}`) идёт
/// как `Keyword`, `SelectorValue` дальнего перехода — как `Number`,
/// символьные `Label`/`Function` (только с резолвером символов, которого у
/// нас нет) — как `LabelAddress`/`FunctionAddress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokKind {
    Mnemonic,
    /// `rep`, `lock`, сегментный префикс.
    Prefix,
    Register,
    /// Число: непосредственный операнд, смещение, масштаб.
    Number,
    /// Цель `jcc`/`jmp` (`0000000140001000h`).
    LabelAddress,
    /// Цель `call`.
    FunctionAddress,
    /// `short`, `qword ptr`, `near`, декораторы AVX-512.
    Keyword,
    /// `+`, `-`, `*`.
    Operator,
    /// `,`, `[`, `]`, `:`.
    Punct,
    /// Директива ассемблера.
    Directive,
    /// Символ данных.
    Data,
    /// Прочий текст: пробел между мнемоникой и операндами, `(bad)`.
    Text,
}

/// Фрагмент текста инструкции с классом. `Decoded::tokens` конкатенируется
/// ровно в `Decoded::text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tok {
    pub kind: TokKind,
    pub text: String,
}

/// Приёмник форматтера iced: каждый `write` — один токен, как есть, без
/// склейки соседей — так конкатенация совпадает с тем, что форматтер писал
/// бы в `String`.
struct TokenSink(Vec<Tok>);

impl FormatterOutput for TokenSink {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        // `FormatterTextKind` объявлен `non_exhaustive`: у новой версии iced
        // может появиться вид, которого мы не знаем, — он идёт как текст.
        let kind = match kind {
            FormatterTextKind::Mnemonic => TokKind::Mnemonic,
            FormatterTextKind::Prefix => TokKind::Prefix,
            FormatterTextKind::Register => TokKind::Register,
            FormatterTextKind::Number | FormatterTextKind::SelectorValue => TokKind::Number,
            FormatterTextKind::LabelAddress | FormatterTextKind::Label => TokKind::LabelAddress,
            FormatterTextKind::FunctionAddress | FormatterTextKind::Function => {
                TokKind::FunctionAddress
            }
            FormatterTextKind::Keyword | FormatterTextKind::Decorator => TokKind::Keyword,
            FormatterTextKind::Operator => TokKind::Operator,
            FormatterTextKind::Punctuation => TokKind::Punct,
            FormatterTextKind::Directive => TokKind::Directive,
            FormatterTextKind::Data => TokKind::Data,
            FormatterTextKind::Text => TokKind::Text,
            _ => TokKind::Text,
        };
        self.0.push(Tok { kind, text: text.to_owned() });
    }
}

/// Одна декодированная инструкция без текста — то, что нужно анализу
/// (обнаружение функций, CFG, подъём): [`Disassembler::decode_insn`] не
/// зовёт форматтер и не выделяет память (ANA-2). Поля — те же, что у
/// [`Decoded`], плюс два признака для `push …; ret` вместо разбора текста
/// (ANA-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub addr: u64,
    pub len: u8,
    pub flow: Flow,
    /// См. [`Decoded::target`].
    pub target: Option<u64>,
    /// См. [`Decoded::value_ref`].
    pub value_ref: Option<u64>,
    /// См. [`Decoded::mem_ref`].
    pub mem_ref: Option<u64>,
    /// См. [`Decoded::indexed_disp`].
    pub indexed_disp: Option<u64>,
    /// См. [`Decoded::based_disp`].
    pub based_disp: Option<u64>,
    /// Ширина доступа по [`mem_ref`](Self::mem_ref) или
    /// [`based_disp`](Self::based_disp) в байтах (`dword [g]` — 4, `movsd
    /// xmm0, [g]` — 8, `byte [eax+g]` — 1); `0`, когда ни того ни другого нет
    /// или ширина не определена. Листинг называет по ней данные (`dword_X`,
    /// `byte_X`), как IDA.
    pub mem_size: u8,
    /// См. [`Decoded::odd`].
    pub odd: bool,
    /// `push` без префиксов `rep`/`repne`/`lock` — инструкция, чей текст
    /// NASM начинается словом `push`.
    pub is_push: bool,
    /// Первый операнд, если это регистр или память: равенство [`Op0`] —
    /// равенство операндов (то, что текст NASM печатает одинаково).
    pub op0: Option<Op0>,
}

/// Первый операнд инструкции как непрозрачный ключ сравнения: регистр —
/// его номер; память — база, индекс, масштаб, смещение, сегмент и размер
/// доступа. Больше ничего о нём здесь не сказано.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op0 {
    Reg(u32),
    Mem { base: u32, index: u32, scale: u32, disp: u64, segment: u32, size: u32 },
}

impl Op0 {
    /// `fs:[0]` — голова цепочки SEH x86 (`mov fs:[0], esp`, `push fs:[0]`):
    /// инструкция с таким первым операндом ставит или снимает кадр
    /// обработчика исключений.
    pub fn is_fs_zero(&self) -> bool {
        matches!(
            *self,
            Op0::Mem { base, index, disp: 0, segment, .. }
                if base == Register::None as u32
                    && index == Register::None as u32
                    && segment == Register::FS as u32
        )
    }
}

impl Insn {
    /// Адрес следующей инструкции — см. [`Decoded::next_addr`].
    pub fn next_addr(&self) -> u64 {
        self.addr.saturating_add(u64::from(self.len))
    }

    /// Байты, которые инструкцией не стали (или которых нет).
    fn invalid(addr: u64) -> Self {
        Insn {
            addr,
            len: 1,
            flow: Flow::Invalid,
            target: None,
            value_ref: None,
            mem_ref: None,
            indexed_disp: None,
            based_disp: None,
            mem_size: 0,
            odd: false,
            is_push: false,
            op0: None,
        }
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
    /// Адрес, который инструкция берёт *как значение*: непосредственный
    /// операнд ширины адреса (`push offset f`, `mov rcx, imm64`) или
    /// эффективный адрес `lea`. Что это за адрес — код, таблица, строка, —
    /// решает тот, у кого есть образ; здесь только число.
    pub value_ref: Option<u64>,
    /// Адрес, по которому инструкция *обращается к памяти* без базового
    /// регистра: абсолютное смещение (`call [table+eax*4]`) или
    /// RIP-относительное (`mov rax, [rip+g]`). Индексный регистр допустим —
    /// так адресуют таблицы, и смещение тогда указывает на их начало.
    /// `[ebp-8]` сюда не попадает: смещение от регистра адресом не является;
    /// `fs:[0]` и `gs:[60h]` — тоже нет: это смещение от базы сегмента.
    pub mem_ref: Option<u64>,
    /// Смещение операнда вида `[base + index*4 + disp]`: доступ к таблице
    /// 32-битных элементов по двум регистрам. Когда в `base` лежит база
    /// образа (`lea rdx,[rip+__ImageBase]`), это таблица RVA переходов
    /// `switch` на x64, и `disp` — её RVA. Само по себе число адресом не
    /// является; кто знает базу — тот и решает.
    pub indexed_disp: Option<u64>,
    /// Смещение операнда памяти с базовым регистром (не `rip`, не
    /// `fs:`/`gs:`, не `lea`): `[eax+6322DAC4h]`, `[esi+ecx*2+X]`.
    /// LST-4: так код читает таблицу данных по индексу, и
    /// смещение — её начало, если это адрес внутри образа; `[ebp-8]`,
    /// `[ecx+10h]` — поле, а не адрес, и это видно тому, у кого есть образ
    /// (смещение вне секций). Здесь только число.
    pub based_disp: Option<u64>,
    /// Инструкция, которой компилятор не выпускает: привилегированная,
    /// наследие 16-битных времён (`aaa`, `enter`, `les`, `push ds`…),
    /// недокументированный опкод `82`, два нулевых байта. Данные, попавшие
    /// под декодер, выдают себя такими инструкциями; см.
    /// `Disassembler::plausible_code`.
    pub odd: bool,
    /// Текст в синтаксисе NASM — для листинга и сообщений.
    pub text: String,
    /// Тот же текст по фрагментам с классами (`Decoded::tokens` конкатенируется
    /// ровно в `text`) — для листинга, который красит и связывает операнды.
    pub tokens: Vec<Tok>,
}

/// Единственный текстовый фрагмент — для байтов, которые инструкцией не
/// стали: конкатенация токенов и здесь равна тексту.
fn text_only(text: &str) -> Vec<Tok> {
    vec![Tok { kind: TokKind::Text, text: text.to_owned() }]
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

/// Что закодировано в числовом поле инструкции ([`Field`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Относительное смещение ближнего перехода или вызова (`rel8`/`rel32`);
    /// [`Field::value`] — цель.
    Branch,
    /// Смещение `[rip + disp]`; значение — адрес, к которому обращаются.
    RipDisp,
    /// Смещение без базового регистра (`[disp]`, `[disp + idx*s]`) — на x86
    /// так адресуют глобальные и ячейки IAT; значение — само смещение.
    AbsDisp,
    /// Смещение от базового регистра (`[reg + disp]`); `indexed` — есть и
    /// индексный регистр. Значение — смещение, расширенное знаком.
    RegDisp { indexed: bool },
    /// Непосредственный операнд; значение — его байты без расширения.
    Imm,
}

/// Числовое поле инструкции: `size` байт с `offset` от её начала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub offset: u8,
    pub size: u8,
    pub kind: FieldKind,
    pub value: u64,
}

/// Числовые поля одной инструкции ([`Disassembler::fields`]): смещение
/// операнда памяти и до двух непосредственных (`enter imm16, imm8`).
/// `len` — длина инструкции; у байтов, не ставших инструкцией, — `0` и
/// полей нет.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fields {
    pub len: u8,
    pub disp: Option<Field>,
    pub imm: Option<Field>,
    pub imm2: Option<Field>,
}

impl Fields {
    /// Все поля по порядку: смещение, затем непосредственные.
    pub fn iter(&self) -> impl Iterator<Item = &Field> {
        self.disp.iter().chain(self.imm.iter()).chain(self.imm2.iter())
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
        let (i, insn) = self.decode_raw(bytes, addr);
        let Some(insn) = insn else {
            let text = if bytes.is_empty() { "(no bytes)" } else { "(bad)" };
            return Decoded {
                addr,
                len: i.len,
                flow: i.flow,
                target: None,
                value_ref: None,
                mem_ref: None,
                indexed_disp: None,
                based_disp: None,
                odd: false,
                text: text.into(),
                tokens: text_only(text),
            };
        };
        // Форматтер пишет в приёмник токенов; текст — их конкатенация, то есть
        // байт в байт то, что он написал бы в `String`.
        let mut sink = TokenSink(Vec::with_capacity(8));
        NasmFormatter::new().format(&insn, &mut sink);
        let tokens = sink.0;
        let text: String = tokens.iter().map(|t| t.text.as_str()).collect();
        Decoded {
            addr,
            len: i.len,
            flow: i.flow,
            target: i.target,
            value_ref: i.value_ref,
            mem_ref: i.mem_ref,
            indexed_disp: i.indexed_disp,
            based_disp: i.based_disp,
            odd: i.odd,
            text,
            tokens,
        }
    }

    /// Как [`decode_at`](Self::decode_at), но без текста: ни форматтера, ни
    /// выделений (ANA-2). Для горячих проходов анализа — обнаружения функций,
    /// восстановления CFG, подъёма, — которым текст не нужен. Поля те же, что
    /// у `decode_at`, байт в байт.
    pub fn decode_insn(&self, bytes: &[u8], addr: u64) -> Insn {
        self.decode_raw(bytes, addr).0
    }

    /// Общее ядро `decode_at` / `decode_insn`: факты об инструкции и сама
    /// инструкция iced (`None` — байтов нет или они не инструкция).
    fn decode_raw(&self, bytes: &[u8], addr: u64) -> (Insn, Option<Instruction>) {
        if bytes.is_empty() {
            return (Insn::invalid(addr), None);
        }

        let mut decoder = Decoder::with_ip(self.bits, bytes, addr, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);

        if insn.is_invalid() {
            return (Insn::invalid(addr), None);
        }

        let flow = match insn.flow_control() {
            FlowControl::Next => Flow::Next,
            FlowControl::UnconditionalBranch => Flow::Jump,
            FlowControl::ConditionalBranch => Flow::CondJump,
            FlowControl::Call => Flow::Call,
            FlowControl::Return => Flow::Return,
            FlowControl::IndirectBranch => Flow::IndirectJump,
            FlowControl::IndirectCall => Flow::IndirectCall,
            // Прерывание и исключение (`int3`, `int 29h`, `ud2`) обрывают
            // линейный поток, и цели у них нет — ловушка, не переход (ANA-3).
            FlowControl::Interrupt | FlowControl::Exception => Flow::Trap,
            // `xbegin` уходит на обработчик отказа — статически продолжить
            // поток нечем; для CFG это косвенный переход без известной цели.
            FlowControl::XbeginXabortXend => Flow::IndirectJump,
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

        let (value_ref, mem_ref, indexed_disp, based_disp) = operand_refs(&insn);
        let is_push = insn.mnemonic() == Mnemonic::Push
            && !insn.has_rep_prefix()
            && !insn.has_repne_prefix()
            && !insn.has_lock_prefix();
        let op0 = match (insn.op_count() > 0).then(|| insn.op0_kind()) {
            Some(OpKind::Register) => Some(Op0::Reg(insn.op0_register() as u32)),
            Some(OpKind::Memory) => Some(Op0::Mem {
                base: insn.memory_base() as u32,
                index: insn.memory_index() as u32,
                scale: insn.memory_index_scale(),
                disp: insn.memory_displacement64(),
                segment: insn.segment_prefix() as u32,
                size: insn.memory_size() as u32,
            }),
            _ => None,
        };
        let facts = Insn {
            addr,
            len: insn.len() as u8,
            flow,
            target,
            value_ref,
            mem_ref,
            indexed_disp,
            based_disp,
            mem_size: if mem_ref.is_some() || based_disp.is_some() {
                u8::try_from(insn.memory_size().size()).unwrap_or(0)
            } else {
                0
            },
            odd: odd_instruction(&insn, bytes),
            is_push,
            op0,
        };
        (facts, Some(insn))
    }

    /// Числовые поля инструкции в начале `bytes` — где в её байтах лежат
    /// смещение операнда памяти и непосредственные операнды, и что каждое
    /// значит ([`FieldKind`]). Смещения — из декодера (`ConstantOffsets`
    /// iced), не из разбора байтов здесь. Байты, которые инструкцией не
    /// стали, полей не имеют.
    ///
    /// Для нормализации тела функции (FID-1): поле, чьё значение зависит от
    /// адреса загрузки или раскладки образа, маскируется, прочие байты
    /// остаются как есть.
    pub fn fields(&self, bytes: &[u8], addr: u64) -> Fields {
        let mut decoder = Decoder::with_ip(self.bits, bytes, addr, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            return Fields::default();
        }
        let offsets = decoder.get_constant_offsets(&insn);
        let raw = |offset: usize, size: usize| {
            bytes[offset..offset + size]
                .iter()
                .rev()
                .fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
        };
        let memory = (0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory);
        let disp = (memory && offsets.has_displacement()).then(|| {
            let (offset, size) = (offsets.displacement_offset(), offsets.displacement_size());
            let (kind, value) = match insn.memory_base() {
                Register::RIP | Register::EIP => (FieldKind::RipDisp, insn.ip_rel_memory_address()),
                Register::None => (FieldKind::AbsDisp, insn.memory_displacement64()),
                _ => (
                    FieldKind::RegDisp { indexed: insn.memory_index() != Register::None },
                    insn.memory_displacement64(),
                ),
            };
            Field { offset: offset as u8, size: size as u8, kind, value }
        });
        let branch = (0..insn.op_count()).any(|i| {
            matches!(
                insn.op_kind(i),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        });
        let imm = offsets.has_immediate().then(|| {
            let (offset, size) = (offsets.immediate_offset(), offsets.immediate_size());
            if branch {
                Field {
                    offset: offset as u8,
                    size: size as u8,
                    kind: FieldKind::Branch,
                    value: insn.near_branch_target(),
                }
            } else {
                Field {
                    offset: offset as u8,
                    size: size as u8,
                    kind: FieldKind::Imm,
                    value: raw(offset, size),
                }
            }
        });
        let imm2 = offsets.has_immediate2().then(|| {
            let (offset, size) = (offsets.immediate_offset2(), offsets.immediate_size2());
            Field {
                offset: offset as u8,
                size: size as u8,
                kind: FieldKind::Imm,
                value: raw(offset, size),
            }
        });
        Fields { len: insn.len() as u8, disp, imm, imm2 }
    }

    /// Разрядность режима: 16, 32 или 64. Ширина указателя в байтах — `bits / 8`.
    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Похожи ли байты на начало кода, который мог написать компилятор.
    ///
    /// Указатель в исполняемую секцию — не обязательно указатель на код:
    /// MSVC кладёт в `.text` таблицы переходов, таблицы областей SEH и
    /// `FuncInfo` C++-исключений, а системные DLL со слитым `.rdata` — ещё
    /// и GUID, строки, таблицы виртуальных функций; ссылается на них код
    /// так же, как на функции. Здесь декодируются до четырёх инструкций
    /// подряд (меньше, если раньше встретился уход потока), и каждая обязана
    /// быть такой, какую компилятор мог выпустить:
    ///
    /// - настоящей инструкцией и не странной (`Decoded::odd`: не
    ///   привилегированной, не из наследия 16-битных времён, не опкодом `82`,
    ///   не двумя нулевыми байтами) и не `int3` — это набивка между
    ///   функциями, а не их начало;
    /// - с адресами, ведущими в образ: абсолютный операнд памяти (кроме
    ///   `fs:`/`gs:`) и смещение от регистра длиннее 24 бит — это адреса
    ///   глобальных, и у кода они внутри образа, а у GUID и текста — где
    ///   угодно. Что внутри образа, решает `in_image`.
    ///
    /// Окно может кончиться посреди инструкции (`PageSource` отдаёт не
    /// больше `HALO + 1` байт): обрезанная инструкция — не улика, на ней
    /// проверка просто останавливается. Пустое окно — не код.
    pub fn plausible_code(&self, bytes: &[u8], addr: u64, in_image: impl Fn(u64) -> bool) -> bool {
        let mut decoder = Decoder::with_ip(self.bits, bytes, addr, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut seen = 0;
        while seen < 4 && decoder.can_decode() {
            let at = decoder.position();
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                return decoder.last_error() == DecoderError::NoMoreBytes && seen > 0;
            }
            if odd_instruction(&insn, &bytes[at..])
                || matches!(insn.mnemonic(), Mnemonic::Int3 | Mnemonic::Int1)
                || !addresses_in_image(&insn, self.bits, &in_image)
            {
                return false;
            }
            seen += 1;
            if insn.flow_control() != FlowControl::Next {
                break;
            }
        }
        seen > 0
    }
}

/// `Decoded::odd`: инструкция, которой в откомпилированном коде не бывает,
/// по её байтам (`bytes` начинаются с неё). `int3` сюда не входит: после
/// вызова функции, которая не возвращается, компилятор ставит именно его.
fn odd_instruction(insn: &Instruction, bytes: &[u8]) -> bool {
    insn.is_privileged()
        || bytes.starts_with(&[0, 0])
        || bytes.first() == Some(&0x82)
        || never_compiled(insn)
}

/// Инструкция из наследия 16-битных времён, сегментная или иная, какой
/// компилятор не выпускает: BCD (`aaa`, `daa`…), `enter`/`retf`/`into`/
/// `bound`/`arpl`, `les`/`lds`, `pusha`/`popa`, `xlat`, `loop*`,
/// обращения к сегментным регистрам (`mov ss,ax`, `push ds`), строковые
/// `scas`/`lods`/`cmps` без `rep`. `lahf`/`sahf` и `clc`/`stc`/`cmc` не
/// здесь: MSVC ставит `sahf` после `fnstsw ax`, а `lahf` — в
/// `math_modf`/`math_log` lua x86.
fn never_compiled(insn: &Instruction) -> bool {
    use Mnemonic::*;
    if matches!(
        insn.mnemonic(),
        Aaa | Aad
            | Aam
            | Aas
            | Daa
            | Das
            | Enter
            | Retf
            | Into
            | Bound
            | Arpl
            | Les
            | Lds
            | Lss
            | Lfs
            | Lgs
            | Pusha
            | Pushad
            | Popa
            | Popad
            | Xlatb
            | Salc
            | Loop
            | Loope
            | Loopne
            | Jcxz
            | Jecxz
            | Jrcxz
            | Iret
            | Iretd
            | Iretq
    ) {
        return true;
    }
    let bare_string = matches!(
        insn.mnemonic(),
        Scasb
            | Scasw
            | Scasd
            | Scasq
            | Lodsb
            | Lodsw
            | Lodsd
            | Lodsq
            | Cmpsb
            | Cmpsw
            | Cmpsd
            | Cmpsq
    ) && !insn.has_rep_prefix()
        && !insn.has_repne_prefix();
    if bare_string {
        return true;
    }
    (0..insn.op_count())
        .any(|i| insn.op_kind(i) == OpKind::Register && insn.op_register(i).is_segment_register())
}

/// Адреса операндов памяти ведут в образ: абсолютные (без базового
/// регистра, кроме `fs:`/`gs:`) — всегда, смещения от регистра — если они
/// длиннее 24 бит. В 32-битном режиме смещение — 32-битное со знаком
/// (`[ebp-0Ch]` — это `0xFFFFFFF4`, а не четыре гигабайта). `lea` не
/// обращается к памяти и не проверяется: `lea eax,[eax*4+10h]` — арифметика.
fn addresses_in_image(insn: &Instruction, bits: u32, in_image: &impl Fn(u64) -> bool) -> bool {
    if insn.mnemonic() == Mnemonic::Lea {
        return true;
    }
    for i in 0..insn.op_count() {
        if insn.op_kind(i) != OpKind::Memory {
            continue;
        }
        let disp = insn.memory_displacement64();
        match insn.memory_base() {
            Register::None if insn.memory_index() == Register::None => {
                if insn.segment_prefix() == Register::None && !in_image(disp) {
                    return false;
                }
            }
            Register::None => {
                if !in_image(disp) {
                    return false;
                }
            }
            Register::RIP | Register::EIP => {
                if !in_image(insn.ip_rel_memory_address()) {
                    return false;
                }
            }
            _ => {
                let signed = if bits == 64 { disp as i64 } else { i64::from(disp as u32 as i32) };
                if signed.unsigned_abs() >= 1 << 24 && !in_image(disp) {
                    return false;
                }
            }
        }
    }
    true
}

/// Адреса, которые инструкция называет операндами: см. `Decoded::value_ref`,
/// `Decoded::mem_ref`, `Decoded::indexed_disp` и `Decoded::based_disp`. Ветвления и вызовы сюда не
/// входят — у них `target`.
///
/// Операнд с префиксом `fs:`/`gs:` адреса образа не называет: смещение
/// там — от базы сегмента (TEB/TIB: `mov eax,fs:[0]` — цепочка SEH,
/// `mov rax,gs:[60h]` — PEB), и в образ оно не ведёт. Такому операнду не
/// даётся ни `mem_ref`, ни `indexed_disp` — родственное исключение тому,
/// что у `plausible_code` (`addresses_in_image`): там снят любой сегментный
/// префикс, но только у операнда без базы и индекса, здесь — `fs`/`gs` у
/// любой памяти; на коде компиляторов формы совпадают. Иначе `mem_ref = Some(0)` у
/// пролога SEH отсеивал бы функцию, известную только по указателю.
fn operand_refs(insn: &Instruction) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut value_ref = None;
    let mut mem_ref = None;
    let mut indexed_disp = None;
    let mut based_disp = None;
    let segmented = matches!(insn.segment_prefix(), Register::FS | Register::GS);
    for i in 0..insn.op_count() {
        match insn.op_kind(i) {
            OpKind::Immediate32 => value_ref = value_ref.or(Some(u64::from(insn.immediate32()))),
            // `mov r/m64, imm32` расширяет знаком; в виде `u64` это тот же
            // адрес, что увидит процессор.
            OpKind::Immediate32to64 => {
                value_ref = value_ref.or(Some(insn.immediate32to64() as u64));
            }
            OpKind::Immediate64 => value_ref = value_ref.or(Some(insn.immediate64())),
            OpKind::Memory if segmented => {}
            OpKind::Memory => {
                let absolute = match insn.memory_base() {
                    Register::None => Some(insn.memory_displacement64()),
                    Register::RIP | Register::EIP => Some(insn.ip_rel_memory_address()),
                    _ => None,
                };
                if let Some(addr) = absolute {
                    if insn.mnemonic() == Mnemonic::Lea {
                        value_ref = value_ref.or(Some(addr));
                    } else {
                        mem_ref = mem_ref.or(Some(addr));
                    }
                } else if insn.mnemonic() != Mnemonic::Lea {
                    let disp = insn.memory_displacement64();
                    if insn.memory_index() != Register::None && insn.memory_index_scale() == 4 {
                        indexed_disp = indexed_disp.or(Some(disp));
                    }
                    if disp != 0 {
                        based_disp = based_disp.or(Some(disp));
                    }
                }
            }
            _ => {}
        }
    }
    (value_ref, mem_ref, indexed_disp, based_disp)
}
