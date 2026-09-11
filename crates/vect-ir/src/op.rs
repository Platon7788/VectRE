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

    // ── Предикаты. Выход всегда размером 1 байт ──────────────────────────
    IntEqual,
    IntNotEqual,
    /// Беззнаковое «меньше».
    IntLess,
    /// Знаковое «меньше».
    IntSLess,
    IntLessEqual,
    IntSLessEqual,
    /// Перенос беззнакового сложения — то, что x86 зовёт CF.
    IntCarry,
    /// Переполнение знакового сложения — то, что x86 зовёт OF после `add`.
    IntSCarry,
    /// Переполнение знакового вычитания — OF после `sub`.
    IntSBorrow,

    // ── Изменение ширины ─────────────────────────────────────────────────
    IntZExt,
    IntSExt,
    /// `out = in0 >> (in1 * 8)`, усечённое до размера выхода. Как P-Code
    /// выражает «взять младшие байты».
    SubPiece,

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
    CallInd,
    Return,

    /// Операция, семантику которой мы намеренно не моделируем:
    /// `out.. = intrinsic(name, in0..)`.
    ///
    /// Сюда уходят AVX, `cpuid`, `rdtsc` и строковые операции. Моделировать
    /// `vpshufb` ради вывода, который всё равно напечатается как
    /// `_mm256_shuffle_epi8`, — потраченные месяцы; полную семантику даёт
    /// эмулятор. В A2 не порождается ничем, объявлена ради задачи A2b.
    Intrinsic,
}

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
#[derive(Debug, Clone, Default)]
pub struct FuncIr {
    ops: Vec<Op>,
    /// Адрес инструкции, породившей операцию с тем же индексом.
    ///
    /// Отдельным вектором, а не полем `Op`: адрес нужен карте соответствий и
    /// печати, но не вычислению, и держать его рядом значило бы таскать через
    /// кэш при каждом обходе.
    addrs: Vec<u64>,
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
    pub fn ops_at(&self, addr: u64) -> impl Iterator<Item = (OpId, &Op)> {
        self.ops()
            .filter(move |(id, _)| self.addrs[id.index()] == addr)
    }
}
