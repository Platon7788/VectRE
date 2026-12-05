use smallvec::SmallVec;

use crate::Varnode;

/// Операция промежуточного представления.
///
/// Подмножество инвентаря P-Code — того самого, что вылизан двадцатью годами
/// эксплуатации Ghidra и покрывает x86 без дыр. Здесь ровно то, что нужно
/// двадцати мнемоникам стадии A2: остальные опкоды приезжают вместе со своими
/// инструкциями, потому что опкод без инструкции нечем проверить.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpCode {
    /// `out = in0`. Размеры совпадают.
    Copy,

    // ── Целочисленная арифметика ─────────────────────────────────────────
    IntAdd,
    IntSub,
    IntMult,
    /// Дополнительный код: `out = -in0`.
    IntNegate,
    /// Побитовое отрицание: `out = !in0`.
    IntNot,
    IntAnd,
    IntOr,
    IntXor,
    /// Логический сдвиг влево.
    IntLeft,
    /// Логический сдвиг вправо.
    IntRight,
    /// Арифметический сдвиг вправо.
    IntSRight,
    /// Беззнаковое деление. Деление на ноль — ошибка интерпретации, не
    /// значение: у процессора это #DE, и притворяться, что результат есть,
    /// значит согласиться с эмулятором в том, чего он не делал.
    IntDiv,
    /// Знаковое деление. Кроме нуля отказывает и на `MIN / -1`: частное не
    /// помещается в ширину, и процессор считает это тем же #DE.
    IntSDiv,
    /// Остаток беззнакового деления. Отказывает там же, где `IntDiv`.
    IntRem,
    /// Остаток знакового деления. Отказывает там же, где `IntSDiv`.
    IntSRem,

    // ── Предикаты. Выход всегда размером 1 байт ──────────────────────────
    IntEqual,
    IntNotEqual,
    /// Беззнаковое «меньше».
    IntLess,
    /// Знаковое «меньше».
    IntSLess,
    IntLessEqual,
    IntSLessEqual,
    /// Было ли переполнение при беззнаковом сложении `in0 + in1`.
    IntCarry,
    /// Было ли переполнение при знаковом сложении `in0 + in1`, то есть не
    /// помещается ли результат в знаковый диапазон входной ширины.
    IntSCarry,
    /// То же для знакового вычитания `in0 - in1`.
    IntSBorrow,

    // ── Изменение ширины ─────────────────────────────────────────────────
    IntZExt,
    IntSExt,
    /// `out = in0 >> (in1 * 8)`, усечённое до размера выхода. Как P-Code
    /// выражает «взять младшие байты».
    SubPiece,
    /// `out = in0:in1` — старшая часть слева. `out.size` равен сумме.
    ///
    /// Нужен там, где инструкция пишет пару регистров как одно число:
    /// `rdx:rax` у `mul` и `div`. Обратная операция — `SubPiece`.
    Piece,

    // ── Логика над однобайтовыми предикатами ─────────────────────────────
    BoolAnd,
    BoolOr,
    BoolNot,

    // ── Память ───────────────────────────────────────────────────────────
    /// `out = [in0]`, где `in0` — адрес.
    Load,
    /// `[in0] = in1`.
    Store,

    // ── Управление ───────────────────────────────────────────────────────
    /// Безусловный переход на константу `in0`.
    Branch,
    /// Переход на `in0`, если однобайтовый `in1` ненулевой.
    CBranch,
    /// Переход по вычисленному адресу `in0`.
    BranchInd,
    Call,
    /// Вызов по вычисленному адресу `in0`. Константа `in1`, если она есть, —
    /// адрес проверки цели (Control Flow Guard) перед вызовом.
    CallInd,
    Return,

    /// Операция, семантику которой представление намеренно не описывает:
    /// `out = intrinsic(in0..)`.
    ///
    /// Существует, чтобы инструкция, чью семантику моделировать невыгодно,
    /// попадала в IR как непрозрачный узел с честно перечисленными входами и
    /// выходом, а не выпадала из него молча. Какие именно инструкции это
    /// заслуживают — вопрос лифтера, и решается он там; здесь это просто
    /// опкод, о котором известно, что вычислить его нельзя.
    ///
    /// Номер различает интринсики между собой. Что за ним стоит, знает
    /// только тот, кто его выдал: этот крейт не знает, что существует x86,
    /// и имени номеру дать не может — только напечатать его.
    ///
    /// Выход один, потому что [`Op::output`] один: инструкция с несколькими
    /// приёмниками пишет их одной величиной суммарной ширины, а лифтер
    /// раздаёт её по кускам `SubPiece`. Выхода может и не быть — `int3`
    /// ничего не пишет, — поэтому [`OpCode::has_output`] для этого опкода
    /// отвечает «может», а не «обязан».
    Intrinsic(IntrinsicId),
}

/// Непрозрачный идентификатор интринсика.
///
/// Что за ним стоит — знает лифтер; здесь это число, по которому два
/// интринсика можно отличить друг от друга. Число, а не строка, чтобы
/// сравнение было сравнением, а не разбором имени, и чтобы тот, кто однажды
/// возьмётся интринсик исполнять, получил его по тому же номеру, по которому
/// лифтер его выдал. Номер стабилен только в пределах одной версии
/// декодера, из которого лифтер его берёт: между версиями нумерация
/// кодировок сдвигается, и потому это число нельзя сериализовать — в файл,
/// в снимок, в тест по константе; оно живёт ровно столько, сколько процесс.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IntrinsicId(pub u32);

impl OpCode {
    /// Даёт ли операция значение.
    pub fn has_output(self) -> bool {
        !matches!(
            self,
            OpCode::Store
                | OpCode::Branch
                | OpCode::CBranch
                | OpCode::BranchInd
                | OpCode::Call
                | OpCode::CallInd
                | OpCode::Return
        )
    }

    /// Возвращает ли операция однобайтовый предикат.
    pub fn is_predicate(self) -> bool {
        matches!(
            self,
            OpCode::IntEqual
                | OpCode::IntNotEqual
                | OpCode::IntLess
                | OpCode::IntSLess
                | OpCode::IntLessEqual
                | OpCode::IntSLessEqual
                | OpCode::IntCarry
                | OpCode::IntSCarry
                | OpCode::IntSBorrow
                | OpCode::BoolAnd
                | OpCode::BoolOr
                | OpCode::BoolNot
        )
    }

    /// Знаковость целого деления или остатка (`Some(true)` — `IntSDiv`,
    /// `IntSRem`); у прочих операций — `None`.
    pub fn division_signedness(self) -> Option<bool> {
        match self {
            OpCode::IntDiv | OpCode::IntRem => Some(false),
            OpCode::IntSDiv | OpCode::IntSRem => Some(true),
            _ => None,
        }
    }

    /// Может ли операция отказать как деление (x86 `#DE`): целое деление
    /// или остаток, делитель которого не известная константа (`divisor` —
    /// значение и ширина), равен нулю или, у знакового, `-1` (`MIN / -1`).
    /// Такую операцию нельзя ни выбросить, ни перенести через эффект, как
    /// чистую: отказ — её наблюдаемый исход.
    ///
    /// x86 `div`/`idiv` делит пару `EDX:EAX` (вдвое шире делителя) и кладёт
    /// частное в одну половину: при мусоре в старшей половине (`EDX ≥
    /// делителя`) частное не помещается — `#DE` и при ненулевом
    /// константном делителе. Константный делитель снимает отказ, только
    /// если `dividend_extended`: делимое доказанно — нулевое (беззнаковое)
    /// или знаковое (знаковое) расширение своей младшей половины; тогда
    /// `|частное| ≤ |младшая половина|` и помещается.
    pub fn division_may_trap(self, divisor: Option<(u64, u16)>, dividend_extended: bool) -> bool {
        let Some(signed) = self.division_signedness() else { return false };
        let Some((value, size)) = divisor else { return true };
        let mask = if size >= 8 { u64::MAX } else { (1u64 << (u32::from(size) * 8)) - 1 };
        let value = value & mask;
        !dividend_extended || value == 0 || (signed && value == mask)
    }

    /// Константа `value` ширины `size` — расширение (`signed` — знаковое,
    /// иначе нулевое) своей младшей половины: делимое, частное которого
    /// помещается в половину ([`Self::division_may_trap`]). 16-байтная
    /// константа хранится в `u64` со старшими байтами нуля (расширение
    /// отрицательной константы в 16 байт ни один проход не сворачивает):
    /// знаковому нужен сброшенный бит 63.
    pub fn constant_dividend_extended(value: u64, size: u16, signed: bool) -> bool {
        match size {
            16 => !signed || (value as i64) >= 0,
            2 | 4 | 8 => {
                let bits = u32::from(size) * 4;
                let full = if size == 8 { value } else { value & ((1u64 << (bits * 2)) - 1) };
                let low = full & ((1u64 << bits) - 1);
                let extended = if signed && low >> (bits - 1) & 1 == 1 {
                    low | (((1u64 << bits) - 1) << bits)
                } else {
                    low
                };
                extended == full
            }
            _ => false,
        }
    }
}

/// Одна операция.
///
/// `SmallVec<[Varnode; 2]>` для входов: у подавляющего большинства операций их
/// один или два, и куча выделяется только под `Intrinsic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    pub code: OpCode,
    pub output: Option<Varnode>,
    pub inputs: SmallVec<[Varnode; 2]>,
}

impl Op {
    pub fn new(code: OpCode, inputs: &[Varnode]) -> Self {
        Self { code, output: None, inputs: SmallVec::from_slice(inputs) }
    }

    pub fn with_output(code: OpCode, output: Varnode, inputs: &[Varnode]) -> Self {
        Self { code, output: Some(output), inputs: SmallVec::from_slice(inputs) }
    }
}

/// Операция в виде `выход = ОПКОД вход, вход`.
///
/// Операции без выхода печатаются без стрелки — это `Store` и передачи
/// управления, и отсутствие выхода у них не умолчание, а часть смысла.
///
/// Интринсик печатается как `INTRINSIC#<номер>`: имени у номера здесь нет
/// и быть не может, а `Debug` показал бы обёртку структуры вместо числа.
impl std::fmt::Display for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(out) = self.output {
            write!(f, "{out} = ")?;
        }
        match self.code {
            OpCode::Intrinsic(id) => write!(f, "INTRINSIC#{}", id.0)?,
            code => write!(f, "{code:?}")?,
        }
        for (i, input) in self.inputs.iter().enumerate() {
            write!(f, "{} {input}", if i == 0 { "" } else { "," })?;
        }
        Ok(())
    }
}

/// Блок функции — диапазон в плоской арене операций и диапазон адресов.
///
/// `id` и `succs` — из `Cfg`, скопированные при подъёме. Исполнитель на
/// `BranchInd`/`Return` берёт цель, только если она — **начало** преемника
/// (`succs`); нет дуги — `Left`, даже когда адрес лежит в этой же функции.
/// Адреса — не производная от операций: инструкция без операций (`nop`)
/// адреса в арене не оставляет, а блок из одних `nop` — не оставляет и
/// операций, и без `start..end` исполнитель не отличил бы переход на такой
/// блок от перехода в разрыв между блоками.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockIr {
    pub id: crate::BlockId,
    /// Адреса блока по CFG — `[start, end)`.
    pub start: u64,
    pub end: u64,
    pub ops: std::ops::Range<usize>,
    /// Преемники CFG — те же `BlockId`, что у [`crate::BasicBlock::succs`].
    pub succs: Vec<crate::BlockId>,
}

/// Индекс операции в арене.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId(u32);

impl OpId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Операции одной функции, подряд и плоско.
///
/// Индексы `u32`, никаких `Box` и `Rc`: обход идёт линейно по кэшу, а
/// клонирование для «а что если» — это `memcpy`, а не обход графа.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FuncIr {
    ops: Vec<Op>,
    /// Адрес инструкции, породившей операцию с тем же индексом.
    ///
    /// Отдельным вектором, а не полем `Op`: адрес нужен карте соответствий и
    /// печати, но не вычислению, и держать его рядом значило бы таскать через
    /// кэш при каждом обходе.
    addrs: Vec<u64>,
    /// Блоки — диапазоны в `ops`, по порядку и без пропусков в вызовах
    /// `add_block`. Пусто, пока их не завели явно: подъём без разбиения на
    /// блоки — законный промежуточный результат, а не ошибка.
    blocks: Vec<BlockIr>,
}

impl FuncIr {
    pub fn new() -> Self {
        Self::default()
    }

    /// Добавить операцию, порождённую инструкцией по адресу `addr`.
    pub fn push(&mut self, addr: u64, op: Op) -> OpId {
        let id = OpId(self.ops.len() as u32);
        self.ops.push(op);
        self.addrs.push(addr);
        id
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// # Panics
    ///
    /// Паникует, если `id` получен от другой арены. `OpId` не сконструировать
    /// снаружи — единственный источник — [`FuncIr::push`].
    pub fn op(&self, id: OpId) -> &Op {
        &self.ops[id.index()]
    }

    /// Адрес инструкции, породившей операцию.
    pub fn addr_of(&self, id: OpId) -> u64 {
        self.addrs[id.index()]
    }

    pub fn ops(&self) -> impl Iterator<Item = (OpId, &Op)> {
        self.ops.iter().enumerate().map(|(i, op)| (OpId(i as u32), op))
    }

    /// Операции, порождённые инструкцией по адресу `addr`.
    ///
    /// Обход всей арены — на каждый вызов. Когда операция инструкции уже
    /// известна, дешевле [`FuncIr::ops_of_insn`].
    pub fn ops_at(&self, addr: u64) -> impl Iterator<Item = (OpId, &Op)> {
        self.ops().filter(move |(id, _)| self.addrs[id.index()] == addr)
    }

    /// Операции той же инструкции, что и `id`: соседние в арене операции с
    /// тем же адресом, по порядку (ANA-8). Подъём кладёт операции
    /// инструкции подряд, так что это те же операции, что у
    /// [`FuncIr::ops_at`] по её адресу, — без обхода всей арены.
    ///
    /// # Panics
    ///
    /// Паникует, если `id` получен от другой арены.
    pub fn ops_of_insn(&self, id: OpId) -> impl Iterator<Item = (OpId, &Op)> {
        let addr = self.addrs[id.index()];
        let mut first = id.index();
        while first > 0 && self.addrs[first - 1] == addr {
            first -= 1;
        }
        let mut end = id.index() + 1;
        while end < self.addrs.len() && self.addrs[end] == addr {
            end += 1;
        }
        (first..end).map(|i| (OpId(i as u32), &self.ops[i]))
    }

    /// Завести блок с адресами `[start, end)` как диапазон `ops`.
    ///
    /// # Panics
    ///
    /// Паникует, если диапазон выходит за арену или начинается раньше конца
    /// предыдущего блока — по операциям или по адресам: блоки кладутся по
    /// возрастанию — так, как проход идёт по функции, — и перехлёст с
    /// предыдущим блоком — это ошибка того, кто строит `FuncIr`, а не то,
    /// что стоит молча терпеть.
    pub fn add_block(
        &mut self,
        id: crate::BlockId,
        start: u64,
        end: u64,
        ops: std::ops::Range<usize>,
    ) {
        assert!(
            ops.end <= self.ops.len(),
            "блок {ops:?} выходит за арену из {} операций",
            self.ops.len()
        );
        if let Some(last) = self.blocks.last() {
            assert!(
                last.ops.end <= ops.start,
                "блок {ops:?} идёт раньше предыдущего {:?}",
                last.ops
            );
            assert!(
                last.end <= start,
                "блок {start:#x}..{end:#x} идёт раньше предыдущего {:#x}..{:#x}",
                last.start,
                last.end
            );
        }
        self.blocks.push(BlockIr { id, start, end, ops, succs: Vec::new() });
    }

    pub fn blocks(&self) -> &[BlockIr] {
        &self.blocks
    }

    /// Блоки для дописывания преемников после [`Self::add_block`].
    pub fn blocks_mut(&mut self) -> &mut [BlockIr] {
        &mut self.blocks
    }

    /// Отбросить операции начиная с индекса `len`, вместе с их адресами.
    ///
    /// Существует ради частичного подъёма: у `X86Lifter::lift` есть ветки,
    /// которые успевают вызвать `Emitter::push` — например, скопировать базу
    /// адреса в `add_register_terms`, — и лишь потом отказать на операнде,
    /// которого модель не знает. Без отката эти операции остаются в арене
    /// как будто инструкция поднялась, хотя вызов вернул `Err`; `truncate`
    /// стирает их до того, как блок закроется вызовом `add_block`.
    ///
    /// # Panics
    ///
    /// Паникует, если `len` больше числа операций в арене или обрезает уже
    /// заведённый блок: оба случая — ошибка того, кто зовёт `truncate` (блок
    /// закрывается после успешных инструкций, а откат нужен раньше), а не
    /// то, что стоит молча терпеть.
    pub fn truncate(&mut self, len: usize) {
        assert!(
            len <= self.ops.len(),
            "truncate({len}) за пределы арены из {} операций",
            self.ops.len()
        );
        if let Some(last) = self.blocks.last() {
            assert!(
                len >= last.ops.end,
                "truncate({len}) обрезает уже заведённый блок {:?}",
                last.ops
            );
        }
        self.ops.truncate(len);
        self.addrs.truncate(len);
    }
}

#[cfg(test)]
mod tests {
    use super::OpCode;

    /// A signed divisor of `-1` (all ones at its width) traps on `MIN / -1`
    /// even over an extended dividend; unsigned all-ones does not, and
    /// another constant over an extended dividend does not either.
    #[test]
    fn a_signed_minus_one_divisor_may_trap_over_an_extended_dividend() {
        for size in [1u16, 2, 4, 8] {
            let ones = if size == 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 };
            for code in [OpCode::IntSDiv, OpCode::IntSRem] {
                assert!(code.division_may_trap(Some((ones, size)), true), "{code:?} {size}");
                // Bits above the width do not hide it.
                assert!(code.division_may_trap(Some((u64::MAX, size)), true), "{code:?} {size}");
                assert!(!code.division_may_trap(Some((7, size)), true), "{code:?} {size}");
            }
            for code in [OpCode::IntDiv, OpCode::IntRem] {
                assert!(!code.division_may_trap(Some((ones, size)), true), "{code:?} {size}");
            }
        }
    }
}
