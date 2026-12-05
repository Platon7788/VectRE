//! Интерпретатор VIR-Low.
//!
//! Не для продакшена. Он существует, чтобы оракул мог спросить «что делает
//! поднятая семантика» и сравнить ответ с настоящим процессором через remu64.
//! Позже он же достаётся деобфускации: константное свёртывание и детект
//! opaque-предикатов — это ровно «выполни кусок VIR на конкретных входах».

#![forbid(unsafe_code)]

pub mod clobber;
mod eval;
mod ssa_run;
pub mod states;

use std::sync::Arc;

use rustc_hash::FxHashMap;
use vect_ir::{BlockIr, CallKeeps, FuncIr, Op, OpCode, Space, Varnode};
use vect_ir::{ImageHashMap, ImageHashSet};

use eval::{divide, eval, mask};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InterpError {
    #[error("cannot write to a constant")]
    WriteToConstant,
    #[error("varnode at {offset:#x}+{size} is past the end of the register file")]
    RegisterOutOfRange { offset: u64, size: u16 },
    #[error("unmapped memory at {addr:#x}")]
    Unmapped { addr: u64 },
    /// Запись в байт read-only сегмента ([`Machine::map_segment`]), не
    /// накрытый страницей `map`. Код (`.text`) и константы (`.rdata`)
    /// образа не пишутся — процессор поднял бы на этом #PF, и обе стороны
    /// оракула отказывают одним и тем же текстом.
    #[error("read-only memory at {addr:#x}")]
    ReadOnly { addr: u64 },
    #[error("{code:?} expects {expected} inputs, got {got}")]
    Arity { code: OpCode, expected: usize, got: usize },
    #[error("{0:?} has no output varnode")]
    MissingOutput(OpCode),
    #[error("{0:?} is not modelled by this interpreter")]
    Unsupported(OpCode),
    /// Делитель ноль или знаковое `MIN / -1`. Одна ошибка на оба случая:
    /// процессор поднимает на них одно и то же #DE, и оракулу важно лишь,
    /// что результата нет.
    #[error("division by zero or signed overflow")]
    DivideByZero,
    /// Исполнение не дошло до выхода за `fuel` **передач управления**
    /// (`Branch`, `CBranch`, `BranchInd`, `Call`, `CallInd`, `Return`).
    /// Ошибка, а не зависание: у `rep` со случайным счётчиком витков было бы
    /// до 2⁶⁴, и тест, формирующий счётчик, обязан это делать сам — топливо
    /// лишь страховка от того, что он забыл.
    ///
    /// Считаются передачи управления, а не все операции, и это ради оракула
    /// 2: у Low и у SSA после DCE операций разное число (флаги, свёрнутые
    /// условия), а передач управления — одно и то же, ровно по одной на
    /// инструкцию перехода (и по одной на виток `rep`). Так обе стороны
    /// кончают топливо на одном и том же переходе, и длинный цикл по
    /// выдуманной памяти — согласие по отказу, а не «Low не дошёл, SSA
    /// дошла». Прямая без переходов конечна и топлива не тратит.
    ///
    /// `at` — адрес передачи управления, на которую топлива не хватило
    /// (`None` у исполнителей без адресов — High, дерево регионов). В текст
    /// ошибки не входит: те сравнивают отказы текстом, а переход у них не
    /// тот же, что у Low. Оракул 2 сверяет его сам (RV-F3): без адреса
    /// «обе кончили топливо» было согласием, где бы каждая ни крутилась.
    #[error("ran out of fuel after {fuel} control transfers")]
    OutOfFuel { fuel: usize, at: Option<u64> },
    /// Операция или φ в SSA читает значение, которого исполнение ещё не
    /// произвело. Это не свойство кода, а нарушение инвариантов SSA —
    /// `validate()` такую функцию отверг бы, — но исполнитель получает
    /// `SsaFunc` откуда угодно, и отвечать на неё обязан ошибкой, а не
    /// паникой или нулём.
    #[error("SSA value #{0} is read before it is defined")]
    UndefinedValue(u32),
}

/// Чем закончилось исполнение [`Machine::run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Достигнут адрес выхода — переходом или концом операций. Косвенный
    /// переход и возврат на `exit` без дуги на начало преемника — `Left(exit)`
    /// (см. [`Machine::run`]).
    Exit,
    /// Взят переход на адрес, для которого в IR нет операций. Это и есть
    /// «ушёл наружу»: оракул сверяет этот адрес с RIP эмулятора.
    Left(u64),
}

/// Кусок памяти с байтами, которые машина не меняет: секция образа.
///
/// Байты — `Arc<[u8]>`, потому что один образ обслуживает тысячи машин
/// (две на каждое состояние каждой функции переписи), и копировать
/// мегабайты `.rdata` в каждую значило бы платить за память, которую
/// никто не пишет. Запись в сегмент идёт в оверлей машины
/// ([`Machine::overlay`]), а не в `bytes`; в read-only сегмент — отказ
/// [`InterpError::ReadOnly`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub base: u64,
    pub bytes: Arc<[u8]>,
    pub writable: bool,
}

impl Segment {
    /// Первый адрес за сегментом. Насыщенно: сегмент у потолка адресного
    /// пространства просто кончается на `u64::MAX`.
    fn end(&self) -> u64 {
        self.base.saturating_add(self.bytes.len() as u64)
    }

    fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr - self.base < self.bytes.len() as u64
    }
}

/// The result of an intrinsic over its inputs, if known
/// ([`Machine::set_intrinsics`]).
pub type Intrinsics = fn(vect_ir::IntrinsicId, &[u128]) -> Option<u128>;

/// Состояние, на котором исполняется VIR.
///
/// Регистровый файл — плоский массив байтов, и это то, что делает субрегистры
/// бесплатными: запись в AH это запись одного байта по смещению 1, а не
/// особый случай.
///
/// Память — два слоя. Нижний — сегменты ([`Machine::map_segment`]): байты
/// образа, общие и неизменяемые. Верхний — оверлей `ram`: всё, что машина
/// записала, и страницы [`Machine::map`] (нули с рождения). Чтение байта
/// идёт оверлей → сегмент → [`InterpError::Unmapped`]; запись — в оверлей,
/// если байт уже в нём (страница или прежняя запись), или если сегмент под
/// ним записываемый; в read-only сегмент — [`InterpError::ReadOnly`]; мимо
/// всего — `Unmapped`. Так страница `map` поверх сегмента побеждает его —
/// оракул кладёт свою страницу данных, не спрашивая образ.
pub struct Machine {
    regs: Vec<u8>,
    /// Оверлей: записанные байты и страницы `map`. Разреженно: оракул
    /// подаёт единицы страниц, а не адресное пространство.
    ram: ImageHashMap<u64, u8>,
    /// Сегменты по возрастанию `base`, без пересечений: байт ищется
    /// двоичным поиском.
    segments: Vec<Segment>,
    /// Временные — до шестнадцати байт, как и всё остальное: `mul` пишет
    /// `rdx:rax` одним значением, и где-то оно должно поместиться целиком.
    // fx-ok: номера временных выдаёт лифтер (счётчик), не образ.
    temps: FxHashMap<u64, u128>,
    /// Куда идти дальше, если операция управления это задала.
    next: Option<u64>,
    /// Режим — 64 или 32: от него зависит, что вызов портит
    /// ([`clobber::volatile_slots`]) и на сколько вызываемый двигает стек.
    bits: u32,
    /// Ленивая память (рулинг B0-R3): адрес, которого нет ни в оверлее, ни
    /// в сегменте, читается как [`clobber::synthetic_mem`] и пишется в
    /// оверлей — вместо отказа `Unmapped`. См. [`Machine::set_lazy_memory`].
    lazy_memory: bool,
    /// Непрозрачные интринсики: см. [`Machine::set_opaque_intrinsics`].
    opaque_intrinsics: bool,
    /// См. [`Machine::set_intrinsics`].
    intrinsics: Option<Intrinsics>,
    /// Сколько байт аргументов снимает вызываемый — по адресу инструкции
    /// вызова (B1, задача 3b): `ret N` у stdcall и у CRT-хелперов вроде
    /// `_allmul`. См. [`Machine::set_purges`].
    purges: ImageHashMap<u64, u32>,
    /// Что вызов не портит (CS-3) — та же таблица, с которой построена SSA.
    /// См. [`Machine::set_call_keeps`].
    call_keeps: CallKeeps,
    /// See [`Machine::set_joined_jumps`].
    joined_jumps: ImageHashSet<u64>,
}

impl Machine {
    /// Машина с регистровым файлом в `reg_bytes` байт.
    pub fn new(reg_bytes: usize) -> Self {
        Self {
            regs: vec![0; reg_bytes],
            ram: ImageHashMap::default(),
            segments: Vec::new(),
            temps: FxHashMap::default(),
            next: None,
            bits: 64,
            lazy_memory: false,
            opaque_intrinsics: false,
            intrinsics: None,
            purges: ImageHashMap::default(),
            call_keeps: CallKeeps::default(),
            joined_jumps: ImageHashSet::default(),
        }
    }

    /// Таблица снятий: адрес инструкции вызова → сколько байт аргументов
    /// вызываемый снимает сам (`ret N`), сверх адреса возврата. По
    /// умолчанию пуста — вызов снимает только адрес возврата, как раньше.
    /// Ключ — адрес вызова, а не цели: у `CallInd` цели нет, а снятие —
    /// свойство точки вызова, как и константа построителя SSA на ней.
    pub fn set_purges(&mut self, purges: ImageHashMap<u64, u32>) {
        self.purges = purges;
    }

    /// Что вызов не портит (CS-3): [`Machine::clobber`] по адресу вызова
    /// оставляет слоты `keeps.at(addr)` как были. Та же таблица, с которой
    /// построена SSA ([`vect_ir::SsaFunc::call_keeps`]): Low, исполненный с
    /// порчей по ABI, а SSA — со сохранением, разошлись бы на любом чтении
    /// сохранённого слота за вызовом. Пустая таблица — порча по ABI.
    pub fn set_call_keeps(&mut self, keeps: CallKeeps) {
        self.call_keeps = keeps;
    }

    /// Conditional jumps that SSA joined with the one before them: they take no
    /// fuel, so both sides of a comparison run out of it at one place.
    pub fn set_joined_jumps(&mut self, jumps: ImageHashSet<u64>) {
        self.joined_jumps = jumps;
    }

    /// Ленивая память: байт, которого машина не видела, не отказ, а
    /// выдумка — детерминированная по адресу ([`clobber::synthetic_mem`]),
    /// одна и та же у двух машин. Чтение **не** кладёт байт в оверлей —
    /// иначе чтение выглядело бы записью при сравнении оверлеев; запись по
    /// такому адресу идёт в оверлей, и дальше читается она. Read-only
    /// сегменты по-прежнему отказывают записи (`ReadOnly`).
    ///
    /// Для оракула 2 (Low ≡ SSA): обе стороны выдумывают одни и те же
    /// байты, равенство остаётся содержательным, а функция проверяется
    /// целиком, не до первого неизвестного указателя. Оракулу 1 (лифтер ≡
    /// процессор) это не подходит — процессор чужой памяти не выдумывает, —
    /// и по умолчанию флаг выключен: поведение ровно прежнее.
    pub fn set_lazy_memory(&mut self, lazy: bool) {
        self.lazy_memory = lazy;
    }

    pub fn lazy_memory(&self) -> bool {
        self.lazy_memory
    }

    /// Непрозрачные интринсики (RV-F3): интринсик с выходом пишет в него
    /// [`clobber::synthetic_intrinsic`] — детерминированную функцию номера
    /// и значений входов, — а не отказывает `Unsupported`. Интринсик без
    /// выхода (`int3`, `int n` — ловушки) отказывает по-прежнему: после
    /// ловушки кода нет, и регистры, которые DCE по праву не довёл до неё,
    /// сравнивать нечем.
    ///
    /// Для оракула 2 (Low ≡ SSA): настоящая семантика `addsd` или `rdtsc`
    /// ему не нужна — нужно, чтобы обе стороны подали интринсику одни и те
    /// же входы, и это равенство выход-хеш проверяет. Оракулу 1 (лифтер ≡
    /// процессор) не годится, и исполнителям High/C тоже (у них модели
    /// интринсика нет): по умолчанию выключено.
    pub fn set_opaque_intrinsics(&mut self, opaque: bool) {
        self.opaque_intrinsics = opaque;
    }

    /// `compute` gives the results of the intrinsics it knows.
    pub fn set_intrinsics(&mut self, compute: Intrinsics) {
        self.intrinsics = Some(compute);
    }

    /// Режим исполнения — 64 (по умолчанию) или 32. Нужен модели вызова:
    /// список волатильных слотов и шаг стека у режимов разные.
    pub fn set_bits(&mut self, bits: u32) {
        self.bits = bits;
    }

    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Вызов по адресу `call_addr` вернулся: волатильные слоты режима
    /// получают [`clobber::synthetic`], остальное не тронуто. Слот, не
    /// помещающийся в регистровый файл, пропускается: у машины с коротким
    /// файлом (тесты) такого регистра просто нет.
    ///
    /// Стек здесь не трогается — это [`Machine::callee_pops`]: `run` зовёт
    /// оба, `run_ssa` — только этот, потому что в SSA возврат стека —
    /// явная операция построителя.
    pub fn clobber(&mut self, call_addr: u64) -> Result<(), InterpError> {
        let keeps = std::mem::take(&mut self.call_keeps);
        let r = self.clobber_except(call_addr, keeps.at(call_addr));
        self.call_keeps = keeps;
        r
    }

    /// Как [`Machine::clobber`], но слоты `kept` вызов сохраняет (CS-3):
    /// [`Machine::run_ssa`] берёт их из [`vect_ir::SsaFunc::call_keeps`],
    /// исполнитель High — из своей функции.
    pub fn clobber_except(&mut self, call_addr: u64, kept: &[Varnode]) -> Result<(), InterpError> {
        for slot in clobber::volatile_slots(self.bits) {
            if kept.contains(&slot) {
                continue;
            }
            if self.fits(&slot) {
                self.write_wide(&slot, clobber::synthetic(call_addr, &slot))?;
            }
        }
        Ok(())
    }

    /// Вызываемый снял адрес возврата: `rsp += ширина указателя`. Лифтер
    /// кладёт адрес возврата явными операциями перед `Call`, и без этого
    /// шага стек после каждого вызова уходил бы на слово вниз, а `ret`
    /// вызывающего читал бы не свой адрес возврата, а адрес за вызовом.
    /// Аргументы, которые под 32-битным stdcall снимает вызываемый (`ret
    /// N`), — из таблицы [`Machine::set_purges`] по адресу вызова
    /// `call_addr`: их число знает только тело вызываемого, и кладёт его
    /// сюда тот, кто это тело видел (`vect-db`: `call_purges`). Нет в
    /// таблице — только адрес возврата.
    pub fn callee_pops(&mut self, call_addr: u64) -> Result<(), InterpError> {
        let sp = clobber::stack_pointer(self.bits);
        if !self.fits(&sp) {
            return Ok(());
        }
        let purge = self.purges.get(&call_addr).copied().unwrap_or(0);
        let step = u64::from(clobber::pointer_size(self.bits)) + u64::from(purge);
        let value = self.read(&sp)?.wrapping_add(step);
        self.write(&sp, value)
    }

    /// Помещается ли регистровый варнод в файл.
    fn fits(&self, vn: &Varnode) -> bool {
        usize::try_from(vn.offset.saturating_add(u64::from(vn.size)))
            .is_ok_and(|end| end <= self.regs.len())
    }

    /// Подложить сегмент под оверлей. Пустой сегмент не отображает ничего
    /// и не хранится.
    ///
    /// # Panics
    ///
    /// Сегменты не пересекаются, и это `assert!`, а не `debug_assert!`:
    /// вызов один на секцию, цена нулевая, а инвариант обязан держаться и
    /// в release — иначе враждебный образ с наложенными секциями заставил
    /// бы чтение молча попадать не в тот сегмент.
    pub fn map_segment(&mut self, seg: Segment) {
        if seg.bytes.is_empty() {
            return;
        }
        let at = self.segments.partition_point(|s| s.base < seg.base);
        assert!(
            at == 0 || self.segments[at - 1].end() <= seg.base,
            "segment at {:#x} overlaps the one at {:#x}",
            seg.base,
            self.segments[at - 1].base
        );
        assert!(
            at == self.segments.len() || seg.end() <= self.segments[at].base,
            "segment at {:#x} overlaps the one at {:#x}",
            seg.base,
            self.segments[at].base
        );
        self.segments.insert(at, seg);
    }

    /// Записанные байты и страницы `map` — то, чем две машины одного
    /// образа могут отличаться после исполнения.
    pub fn overlay(&self) -> &ImageHashMap<u64, u8> {
        &self.ram
    }

    /// Сегмент, содержащий `addr`: последний по `base <= addr`, если адрес
    /// не за его концом.
    fn segment_at(&self, addr: u64) -> Option<&Segment> {
        let i = self.segments.partition_point(|s| s.base <= addr).checked_sub(1)?;
        self.segments[i].contains(addr).then(|| &self.segments[i])
    }

    /// Адрес `i`-го байта доступа с началом `base`. Без ленивой памяти
    /// доступ через `u64::MAX` — `Unmapped` (оракул 1: процессор там
    /// отказывает). С ленивой — адрес по модулю 2^64, как адресная
    /// арифметика x86: у оракула 2 обе стороны видят одни и те же байты, и
    /// `[rcx]` при `rcx = -1` (состояние «единицы») — не повод бросать
    /// сравнение на первом же обращении к памяти (RV-F3: 438 из 592
    /// отказов переписи kernel32 были этим).
    fn byte_addr(&self, base: u64, i: u64) -> Result<u64, InterpError> {
        if self.lazy_memory {
            return Ok(base.wrapping_add(i));
        }
        base.checked_add(i).ok_or(InterpError::Unmapped { addr: base })
    }

    /// Байт по адресу: оверлей, затем сегмент, затем — с ленивой памятью —
    /// выдумка по адресу (в оверлей не кладётся), иначе `Unmapped`.
    fn read_byte(&self, addr: u64) -> Result<u8, InterpError> {
        if let Some(&byte) = self.ram.get(&addr) {
            return Ok(byte);
        }
        match self.segment_at(addr) {
            Some(seg) => Ok(seg.bytes[(addr - seg.base) as usize]),
            None if self.lazy_memory => Ok(clobber::synthetic_mem(addr)),
            None => Err(InterpError::Unmapped { addr }),
        }
    }

    /// Можно ли записать байт по адресу: он уже в оверлее (страница или
    /// прежняя запись), либо под ним записываемый сегмент, либо — с ленивой
    /// памятью — под ним ничего нет (запись заведёт байт в оверлее).
    /// Read-only сегмент отказывает и с ленивой памятью.
    fn check_writable(&self, addr: u64) -> Result<(), InterpError> {
        if self.ram.contains_key(&addr) {
            return Ok(());
        }
        match self.segment_at(addr) {
            Some(seg) if seg.writable => Ok(()),
            Some(_) => Err(InterpError::ReadOnly { addr }),
            None if self.lazy_memory => Ok(()),
            None => Err(InterpError::Unmapped { addr }),
        }
    }

    /// Куда передала управление последняя исполненная операция ветвления.
    pub fn taken_branch(&self) -> Option<u64> {
        self.next
    }

    pub fn clear_branch(&mut self) {
        self.next = None;
    }

    /// Прочитать варнод шириной до восьми байт.
    ///
    /// Узкая обёртка над [`Machine::read_wide`]: для ширин ≤ 8 результат тот
    /// же, а вызывающих, которым шире восьми байт не нужно, — большинство, и
    /// заставлять их усекать `u128` самим значило бы рассыпать `as u64` по
    /// оракулу.
    pub fn read(&self, vn: &Varnode) -> Result<u64, InterpError> {
        self.read_wide(vn).map(|v| v as u64)
    }

    /// Прочитать варнод шириной до шестнадцати байт.
    pub fn read_wide(&self, vn: &Varnode) -> Result<u128, InterpError> {
        match vn.space {
            // Константа несёт значение в `offset`, и он `u64`: шире восьми
            // байт константы не бывает, а маска лишь подтверждает ширину.
            Space::Const => Ok(mask(u128::from(vn.offset), vn.size)),
            Space::Temp => Ok(mask(self.temps.get(&vn.offset).copied().unwrap_or(0), vn.size)),
            Space::Register | Space::Stack => {
                let start = usize::try_from(vn.offset).map_err(|_| {
                    InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size }
                })?;
                let end = start
                    .checked_add(usize::from(vn.size))
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let bytes = self
                    .regs
                    .get(start..end)
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                Ok(le_bytes_to_u128(bytes))
            }
            Space::Ram => {
                let mut value = 0u128;
                for i in 0..u64::from(vn.size) {
                    let at = self.byte_addr(vn.offset, i)?;
                    let byte = self.read_byte(at)?;
                    // Байты за шестнадцатым проверяются на отображение, как
                    // все, но в значение не попадают: шире оно не бывает, а
                    // сдвиг на 128 и больше в Rust — паника.
                    if i < 16 {
                        value |= u128::from(byte) << (i * 8);
                    }
                }
                Ok(value)
            }
        }
    }

    /// Записать варнод шириной до восьми байт. Константа не записывается.
    pub fn write(&mut self, vn: &Varnode, value: u64) -> Result<(), InterpError> {
        self.write_wide(vn, u128::from(value))
    }

    /// Записать варнод шириной до шестнадцати байт. Константа не записывается.
    pub fn write_wide(&mut self, vn: &Varnode, value: u128) -> Result<(), InterpError> {
        let value = mask(value, vn.size);
        match vn.space {
            Space::Const => Err(InterpError::WriteToConstant),
            Space::Temp => {
                self.temps.insert(vn.offset, value);
                Ok(())
            }
            Space::Register | Space::Stack => {
                let start = usize::try_from(vn.offset).map_err(|_| {
                    InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size }
                })?;
                let end = start
                    .checked_add(usize::from(vn.size))
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let slot = self
                    .regs
                    .get_mut(start..end)
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                // Байты за шестнадцатым получают ноль: значение шире не
                // бывает, а сдвиг на 128 и больше в Rust — паника.
                for (i, byte) in slot.iter_mut().enumerate() {
                    *byte = if i < 16 { (value >> (i * 8)) as u8 } else { 0 };
                }
                Ok(())
            }
            Space::Ram => {
                // Запись в неотображённую память — ошибка, ровно как чтение;
                // в read-only сегмент — тоже.
                //
                // Асимметрия тут была бы хуже, чем кажется: оракул сравнивает
                // нас с эмулятором, который запись мимо отображения отвергает.
                // Молча приняв её, мы бы потеряли сигнал именно там, где он
                // нужен, — лифтер, посчитавший неверный адрес записи, выглядел
                // бы исправным.
                //
                // Два прохода, а не один, и это не педантизм: отказ обязан быть
                // атомарным. Проверяя и записывая в одном цикле, частично
                // отображённая запись успевала бы испортить начало и только
                // потом отказать. Обе стороны оракула сообщили бы об ошибке — и
                // разошлись бы состоянием, что для побайтового сравнения худший
                // из исходов: ошибка есть, а видна она не там.
                for i in 0..u64::from(vn.size) {
                    let at = self.byte_addr(vn.offset, i)?;
                    self.check_writable(at)?;
                }
                for i in 0..u64::from(vn.size) {
                    // Повторный `byte_addr` вместо запомненного списка
                    // адресов: цикл выше уже доказал, что он не откажет, а
                    // выделение памяти ради восьми чисел здесь не окупается.
                    let at = self.byte_addr(vn.offset, i)?;
                    self.ram.insert(at, if i < 16 { (value >> (i * 8)) as u8 } else { 0 });
                }
                Ok(())
            }
        }
    }

    /// Сделать страницу памяти доступной.
    ///
    /// Оракул подаёт ровно те страницы, которые нужны тесту: интерпретатору
    /// незачем изображать адресное пространство целиком.
    pub fn map(&mut self, addr: u64, len: usize) {
        for i in 0..len as u64 {
            if let Some(at) = addr.checked_add(i) {
                self.ram.entry(at).or_insert(0);
            }
        }
    }

    /// Исполнить одну операцию.
    pub fn step_op(&mut self, op: &Op) -> Result<(), InterpError> {
        match op.code {
            OpCode::Load => {
                let addr = self.input(op, 0)?;
                let out = op.output.ok_or(InterpError::MissingOutput(op.code))?;
                let value = self.read_wide(&Varnode::ram(addr, out.size))?;
                self.write_wide(&out, value)
            }
            OpCode::Store => {
                self.arity(op, 2)?;
                let addr = self.input(op, 0)?;
                let value = self.input_wide(op, 1)?;
                let size = op.inputs[1].size;
                self.write_wide(&Varnode::ram(addr, size), value)
            }
            OpCode::Branch | OpCode::Call => {
                let target = self.input(op, 0)?;
                self.next = Some(target);
                Ok(())
            }
            OpCode::BranchInd | OpCode::CallInd | OpCode::Return => {
                let target = self.input(op, 0)?;
                self.next = Some(target);
                Ok(())
            }
            OpCode::CBranch => {
                self.arity(op, 2)?;
                let target = self.input(op, 0)?;
                let cond = self.input(op, 1)?;
                if cond != 0 {
                    self.next = Some(target);
                }
                Ok(())
            }
            OpCode::Intrinsic(id) => {
                let out = op.output.ok_or(InterpError::Unsupported(op.code))?;
                let inputs = (0..op.inputs.len())
                    .map(|i| self.input_wide(op, i))
                    .collect::<Result<Vec<u128>, _>>()?;
                let value =
                    self.intrinsics.and_then(|compute| compute(id, &inputs)).or_else(|| {
                        let opaque = || clobber::synthetic_intrinsic(id.0, &inputs, out.size);
                        self.opaque_intrinsics.then(opaque)
                    });
                self.write_wide(&out, value.ok_or(InterpError::Unsupported(op.code))?)
            }
            // Деление — единственная арифметика, у которой есть исход «нет
            // значения». `eval` такого исхода не знает и знать не должен:
            // его `None` значит «опкод не вычисляется». Поэтому перехват
            // здесь, до общей ветки.
            OpCode::IntDiv | OpCode::IntRem | OpCode::IntSDiv | OpCode::IntSRem => {
                self.arity(op, 2)?;
                let out = op.output.ok_or(InterpError::MissingOutput(op.code))?;
                let size = op.inputs[0].size;
                let a = self.read_wide(&op.inputs[0])?;
                let b = self.read_wide(&op.inputs[1])?;
                let value = divide(op.code, a, b, size).ok_or(InterpError::DivideByZero)?;
                self.write_wide(&out, value)
            }
            code => {
                let out = op.output.ok_or(InterpError::MissingOutput(code))?;
                let a = self.input_wide(op, 0)?;
                let in_size = op.inputs[0].size;
                let (b, in1_size) = match op.inputs.get(1) {
                    Some(vn) => (self.read_wide(vn)?, vn.size),
                    None => (0, 0),
                };
                let value = eval(code, a, b, in_size, in1_size, out.size)
                    .ok_or(InterpError::Unsupported(code))?;
                self.write_wide(&out, value)
            }
        }
    }

    /// Вход как адрес или условие — то, что шире восьми байт не бывает.
    fn input(&self, op: &Op, i: usize) -> Result<u64, InterpError> {
        self.input_wide(op, i).map(|v| v as u64)
    }

    /// Вход как значение — до шестнадцати байт.
    fn input_wide(&self, op: &Op, i: usize) -> Result<u128, InterpError> {
        let vn = op.inputs.get(i).ok_or(InterpError::Arity {
            code: op.code,
            expected: i + 1,
            got: op.inputs.len(),
        })?;
        self.read_wide(vn)
    }

    fn arity(&self, op: &Op, expected: usize) -> Result<(), InterpError> {
        if op.inputs.len() == expected {
            Ok(())
        } else {
            Err(InterpError::Arity { code: op.code, expected, got: op.inputs.len() })
        }
    }
}

impl Machine {
    /// Исполнить `ir` с `entry` до `exit`, прыгая по взятым переходам.
    ///
    /// Операции в `ir` лежат в порядке адресов — так их кладёт лифтер, разбирая
    /// инструкции подряд, — и разбор адреса на этом порядке и держится.
    ///
    /// Инструкция без операций (тот же `nop`) собственного адреса не заводит: в
    /// карте «адрес → первая операция» её нет. Адрес перехода `t` разбирается
    /// так:
    /// * `t == exit` — выход;
    /// * `t` есть в карте — прыжок на эту операцию;
    /// * `t > exit`, либо `t` ниже первой операции — уход наружу, `Left(t)`;
    /// * иначе первая операция с адресом `>= t` и `< exit` — исполнение с неё
    ///   (переход попал на `nop`, продолжаем со следующей настоящей операции);
    /// * такой операции нет — это хвостовой `nop`, то есть выход.
    ///
    /// `entry` разбирается тем же путём, но симметрии здесь нет — два отличия:
    /// вход ниже первой операции — это ведущий `nop`, а не уход, и исполнение
    /// начинается с первой операции; а если настоящей операции до `exit` за
    /// входом нет вовсе, это вход мимо кода — `Left(entry)`, а не выход. `fuel`
    /// — верхняя граница числа передач управления ([`InterpError::OutOfFuel`]);
    /// пустой `ir` — сразу выход.
    ///
    /// Если у `ir` есть блоки ([`FuncIr::blocks`]), функция — это её блоки,
    /// а не всё между первым и последним адресом: у функции из нескольких
    /// кусков (хвостовые переходы в другие функции, `.pdata` с границей)
    /// между блоками лежат разрывы, и переход в разрыв — уход наружу, а не
    /// «`nop`, продолжаем со следующей операции»; иначе `call` на адрес в
    /// разрыве исполнял бы чужой блок. Правила: цель внутри блока — этот
    /// блок (с первой операции по адресу `>= t`, а если её нет — с конца
    /// блока, как с цели перехода); проваливание за последнюю операцию
    /// блока — на его `end`, разбираемый как цель; всё, что ни в одном
    /// блоке, — `Left`; косвенный переход и возврат (`BranchInd`,
    /// `Return`) — переход, если цель — **начало** преемника текущего
    /// блока ([`BlockIr::succs`]); иначе `Left(цель)`: нет дуги — нет
    /// аргумента φ (kernel32 `0x180004391`; см. [`Machine::run_ssa`]).
    /// `is_indirect` классифицирует опкод; правило управления — по дуге.
    /// С [`Machine::run_ssa`] это совпадает не целиком: тот знает только
    /// **начала** блоков, и цель в середине блока для него `Left`, а здесь
    /// — этот блок с ближайшей операции. У оракула 2
    /// разница не проявляется (цели переходов в Low — константы на начала
    /// блоков; см. `run_ssa`). И вызов — `Call`/`CallInd` — при блоках
    /// **возвращается**, куда бы он ни вёл ([`Machine::clobber`] по адресу
    /// инструкции вызова, затем [`Machine::callee_pops`], затем следующая
    /// операция), даже если цель — блок этой же функции: вызов не ребро CFG
    /// (`recover_cfg` его не проводит), и функция, зовущая то, куда потом
    /// уходит хвостовым переходом, держит блоки вызываемого как свои, —
    /// исполнять их по вызову значило бы исполнять чужую функцию. Без
    /// блоков (срез инструкций оракула 1) вызов внутрь среза — переход, как
    /// у эмулятора, и ничего не портит.
    pub fn run(
        &mut self,
        ir: &FuncIr,
        entry: u64,
        exit: u64,
        fuel: usize,
    ) -> Result<Stop, InterpError> {
        // Разбирается один адрес — вход или цель перехода. Разница между ними
        // ровно в двух местах ниже, и обе помечены `Kind`, чтобы вход и цель не
        // разъехались двумя редакциями одного правила.
        enum Kind {
            Entry,
            Target,
        }
        enum Step {
            At(usize),
            Exit,
            Left(u64),
        }

        let mut first: ImageHashMap<u64, usize> = ImageHashMap::default();
        let mut ops: Vec<&Op> = Vec::new();
        let mut addrs: Vec<u64> = Vec::new();
        for (id, op) in ir.ops() {
            let addr = ir.addr_of(id);
            first.entry(addr).or_insert(id.index());
            ops.push(op);
            addrs.push(addr);
        }
        // Пустую сборку исполнять нечего. Единственный `nop` не даёт операций,
        // карта пуста, и «пройти сборку до конца» — это сразу выход.
        if ops.is_empty() {
            return Ok(Stop::Exit);
        }

        let blocks = ir.blocks();
        // Блок, содержащий адрес: блоки лежат по возрастанию `start` и не
        // перекрываются (`add_block` это проверяет), так что это двоичный
        // поиск по `start` и одна проверка `end`.
        let block_of = |t: u64| -> Option<&BlockIr> {
            let i = blocks.partition_point(|b| b.start <= t).checked_sub(1)?;
            (t < blocks[i].end).then(|| &blocks[i])
        };
        // Начало блока по его идентификатору — двоичным поиском (IR-1):
        // проверка «есть ли дуга на цель косвенного перехода» шла обходом всех
        // блоков на каждого преемника.
        let mut start_by_id: Vec<(vect_ir::BlockId, u64)> =
            blocks.iter().map(|b| (b.id, b.start)).collect();
        start_by_id.sort_unstable();
        let starts_at = |sid: vect_ir::BlockId, t: u64| -> bool {
            let i = start_by_id.partition_point(|&(id, _)| id < sid);
            start_by_id[i..].iter().take_while(|&&(id, _)| id == sid).any(|&(_, s)| s == t)
        };
        // Куда проваливается операция, если переход не взят: `None` — на
        // следующую операцию арены, `Some(end)` — она последняя в блоке, и
        // дальше конец блока разбирается как цель.
        let mut fall: Vec<Option<u64>> = vec![None; ops.len()];
        // Блок без преемников, чья последняя операция не переход (вызов,
        // который не возвращается: `recover_cfg` кончил на нём блок), дальше
        // не идёт: проваливание — уход на `end`, даже если там начинается
        // другой блок функции (упакованные выходы с ошибкой MSVC /O2).
        let mut dead_end: Vec<bool> = vec![false; ops.len()];
        for b in blocks {
            if !b.ops.is_empty() {
                fall[b.ops.end - 1] = Some(b.end);
                dead_end[b.ops.end - 1] = b.succs.is_empty();
            }
        }

        let resolve_flat = |t: u64, kind: Kind| -> Step {
            if t == exit {
                return Step::Exit;
            }
            if let Some(&at) = first.get(&t) {
                return Step::At(at);
            }
            // Цель за выходом — уход наружу. Цель ниже первой операции — тоже
            // уход, но вход ниже первой операции — это ведущий `nop`, и он
            // продолжается с первой операции, а не уходит.
            if t > exit || (matches!(kind, Kind::Target) && t < addrs[0]) {
                return Step::Left(t);
            }
            // Первая операция с адресом `>= t`. Порядок адресов делает это
            // двоичным поиском; равные адреса (несколько операций одной
            // инструкции) ему не мешают.
            let idx = addrs.partition_point(|&a| a < t);
            if idx < ops.len() && addrs[idx] < exit {
                Step::At(idx)
            } else {
                // Настоящей операции до выхода нет: для перехода это хвостовой
                // `nop` (выход), для входа — вход мимо кода (`Left`).
                match kind {
                    Kind::Target => Step::Exit,
                    Kind::Entry => Step::Left(t),
                }
            }
        };
        let resolve_blocks = |mut t: u64| -> Step {
            loop {
                if t == exit {
                    return Step::Exit;
                }
                let Some(b) = block_of(t) else { return Step::Left(t) };
                if let Some(&at) = first.get(&t) {
                    return Step::At(at);
                }
                // Внутри блока, но не на операции: `nop`. Первая операция
                // блока по адресу `>= t`, а если блок ими и кончается — его
                // конец, как цель перехода. `end > t`, так что цикл идёт
                // вперёд по адресам и кончается.
                let idx = b.ops.start + addrs[b.ops.clone()].partition_point(|&a| a < t);
                if idx < b.ops.end {
                    return Step::At(idx);
                }
                t = b.end;
            }
        };
        let resolve = |t: u64, kind: Kind| -> Step {
            if blocks.is_empty() { resolve_flat(t, kind) } else { resolve_blocks(t) }
        };

        let mut pc = match resolve(entry, Kind::Entry) {
            Step::At(at) => at,
            Step::Exit => return Ok(Stop::Exit),
            Step::Left(t) => return Ok(Stop::Left(t)),
        };
        let mut spent = 0usize;
        loop {
            if is_control(ops[pc]) && !self.joined_jumps.contains(&addrs[pc]) {
                if spent == fuel {
                    return Err(InterpError::OutOfFuel { fuel, at: Some(addrs[pc]) });
                }
                spent += 1;
            }
            self.next = None;
            self.step_op(ops[pc])?;
            let mut taken = self.next.take();
            if taken.is_some() && !blocks.is_empty() && is_call(ops[pc]) {
                // Вызов на уровне функции возвращается, куда бы он ни вёл:
                // волатильные слоты — синтетика по адресу вызова, стек —
                // без адреса возврата, дальше — следующая операция.
                self.clobber(addrs[pc])?;
                self.callee_pops(addrs[pc])?;
                taken = None;
            }
            if let Some(t) = taken
                && !blocks.is_empty()
                && is_indirect(ops[pc])
            {
                // Нет дуги на начало преемника — уход, даже если цель
                // лежит в этой же функции (kernel32 `jmp rcx`).
                let has_edge = block_of(addrs[pc])
                    .is_some_and(|b| b.succs.iter().any(|&sid| starts_at(sid, t)));
                if !has_edge {
                    return Ok(Stop::Left(t));
                }
            }
            let target = match taken {
                Some(target) => target,
                None => match fall[pc] {
                    Some(end) if dead_end[pc] => {
                        return Ok(if end == exit { Stop::Exit } else { Stop::Left(end) });
                    }
                    Some(end) => end,
                    None => {
                        pc += 1;
                        if pc == ops.len() {
                            return Ok(Stop::Exit);
                        }
                        continue;
                    }
                },
            };
            match resolve(target, Kind::Target) {
                Step::At(at) => pc = at,
                Step::Exit => return Ok(Stop::Exit),
                Step::Left(t) => return Ok(Stop::Left(t)),
            }
        }
    }
}

/// Вызов — на уровне функции возврат с порчей волатильных, а не переход
/// (см. [`Machine::run`]).
pub(crate) fn is_call(op: &Op) -> bool {
    matches!(op.code, OpCode::Call | OpCode::CallInd)
}

/// Косвенная передача управления — `BranchInd` и `Return`. На уровне
/// функции (с блоками) оба исполнителя берут цель, только если она —
/// начало преемника текущего блока; иначе уход `Left`. Классификатор
/// опкода; правило управления — по дуге.
pub(crate) fn is_indirect(op: &Op) -> bool {
    matches!(op.code, OpCode::BranchInd | OpCode::Return)
}

/// Передача управления — то, что тратит топливо ([`InterpError::OutOfFuel`]).
pub(crate) fn is_control(op: &Op) -> bool {
    matches!(
        op.code,
        OpCode::Branch
            | OpCode::CBranch
            | OpCode::BranchInd
            | OpCode::Call
            | OpCode::CallInd
            | OpCode::Return
    )
}

fn le_bytes_to_u128(bytes: &[u8]) -> u128 {
    let mut value = 0u128;
    for (i, byte) in bytes.iter().enumerate().take(16) {
        value |= u128::from(*byte) << (i * 8);
    }
    value
}
