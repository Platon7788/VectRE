# Стадия A2: VIR, лифтер и оракул — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Поднять инструкции x86 в промежуточное представление и **доказать** дифференциальным оракулом против remu64, что поднятая семантика совпадает с настоящей — на обоих режимах, 64- и 32-битном.

**Architecture:** `vect-ir` получает варноды и опкоды — атомы, на которых x64 и x32 становятся одним кодом. `vect-vir-interp` исполняет VIR-Low; он не для продакшена, он для оракула, и позже бесплатно достанется деобфускации. `vect-lift` за трейтом `Lifter` переводит одну инструкцию в N операций с **явными присваиваниями флагов**. Оракул приезжает шестой задачей, а не последней: всё, что лифтится после него, проверяется сразу.

**Tech Stack:** Rust stable 1.98, edition 2024 · `iced-x86 1.21` · `remu64` (path, dev-only) · `smallvec` · `rustc-hash` · `thiserror` · `proptest`

**Spec:** `docs/superpowers/specs/2026-09-10-vectre-architecture-design.md` (§4 «VIR», §6.1 «Оракул 1», §10.4 «Что конкретно берём»)

**Предшественник:** `docs/superpowers/plans/2026-09-10-stage-a1-pe-to-cfg.md` (стадия A1, слита в `master`)

## Global Constraints

- **Rust stable только.** Никаких `#![feature]`. `rust-version = "1.98"`, `edition = "2024"`.
- **`vect-ir` не знает, что существует x86.** Варноды, опкоды и арены — структуры данных; ни одного упоминания регистра, мнемоники или кодировки. Знание об архитектуре живёт в `vect-disasm` и `vect-lift`.
- **`iced-x86` строго `1.21`** — тот же, что в remu64. Расхождение декодера превратило бы «другая инструкция» в «другая семантика» прямо в оракуле.
- **Ни одного `+` на адресах.** Любое сложение адреса с величиной из файла — через `checked_add`; переполнение значит «этого адреса нет». Правило стоило стадии A1 трёх раундов ревью.
- **Флаги — явные присваивания, а не побочный эффект.** `INT_CARRY`, `INT_SCARRY`, `INT_SBORROW` вычисляются отдельными операциями в отдельные варноды. Схлопывание обратно в `a < b` — работа стадии A3; здесь семантика честная и полная.
- **Плоские арены, индексы `u32`.** Никаких `Box`, `Rc` или ссылок между узлами IR.
- **Оракул — ворота, а не отчёт.** Расхождение с remu64 означает, что лифтер неверен, пока не доказано обратное. Подгонять ожидание под вывод запрещено.
- **Все внешние пути — в `[workspace.dependencies]`** корневого `Cargo.toml`; крейты ссылаются через `.workspace = true`.

### Два API remu64 — проверены исполнением задачей 6

Справочный код плана опирался на две вещи, прочитанные из сигнатур. Задача 6 подтвердила обе —
и по исходнику, и запуском зависящего от них харнесса. Записано здесь, чтобы следующий читатель
не перепроверял:

1. **`Engine::emu_start(begin, until, timeout, count)`: `count` — предел числа инструкций,
   `0` значит «без предела».** Ровно семантика Unicorn, чей API remu64 повторяет. Подтверждено
   в `remu64/src/engine.rs`: документация у объявления и проверка
   `if self.max_instructions > 0 && instruction_count >= max`. `until` останавливает по
   совпадению адреса, до декодирования. Задача 11 на это опирается, исполняя ровно четыре
   инструкции; ошибись план здесь — оракул сравнивал бы состояния после разного числа шагов и
   молча выдавал расхождения за совпадения.
2. **`remu64::Register::RIP` существует** (`remu64/src/cpu.rs`). Там же ещё раз подтверждён
   порядок перечисления — `RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP…`, — который и заставляет
   таблицу оракула быть именной, а не индексной.

---

## Что A2 покрывает и чего не покрывает

**Покрывает** целочисленное ядро x86 — двадцать мнемоник, выбранных так, чтобы задеть каждый класс опкодов и каждый путь вычисления флагов:

| Класс | Мнемоники |
|---|---|
| Пересылка | `mov`, `movzx`, `movsx`, `lea` |
| Арифметика с флагами | `add`, `sub`, `inc`, `dec`, `neg`, `cmp` |
| Логика с флагами | `and`, `or`, `xor`, `not`, `test` |
| Сдвиги | `shl`, `shr`, `sar` |
| Стек | `push`, `pop` |
| Управление | `jmp`, `jcc`, `call`, `ret` |

**Не покрывает, намеренно:** SSE/AVX (уходят в `INTRINSIC` целиком — спек §4.2), x87, строковые операции, `cpuid`/`rdtsc`, таблицы переходов и косвенные цели, восстановление фрейма. Это стадии A2b и дальше; расширение покрытия — работа повторяющаяся, и её полицейским уже будет оракул, построенный здесь.

---

## Структура файлов

| Файл | Ответственность |
|---|---|
| `crates/vect-ir/src/varnode.rs` | `Space`, `Varnode`, конструкторы |
| `crates/vect-ir/src/op.rs` | `OpCode`, `Op`, `FuncIr` — плоская арена операций |
| `crates/vect-ir/src/lib.rs` | реэкспорты (правка) |
| `crates/vect-ir/tests/varnode_test.rs` | перекрытия и размеры варнодов |
| `crates/vect-ir/tests/funcir_test.rs` | арена: добавление, обход, блоки |
| `crates/vect-vir-interp/src/lib.rs` | `Machine`, `InterpError`, шаг исполнения |
| `crates/vect-vir-interp/src/eval.rs` | вычисление одной операции |
| `crates/vect-vir-interp/tests/arith_test.rs` | арифметика, логика, сравнения, расширения |
| `crates/vect-vir-interp/tests/memory_test.rs` | `LOAD`/`STORE`, ветвления |
| `crates/vect-lift/src/lib.rs` | трейт `Lifter`, `LiftError`, реэкспорты |
| `crates/vect-lift/src/x86/regfile.rs` | раскладка регистрового файла, `iced::Register` → `Varnode` |
| `crates/vect-lift/src/x86/operand.rs` | операнд → варнод; вычисление адреса памяти |
| `crates/vect-lift/src/x86/mod.rs` | `X86Lifter`, диспетчер по мнемонике |
| `crates/vect-lift/src/x86/data.rs` | `mov`, `movzx`, `movsx`, `lea`, `push`, `pop` |
| `crates/vect-lift/src/x86/alu.rs` | `add`, `sub`, `inc`, `dec`, `neg`, `cmp`, `and`, `or`, `xor`, `not`, `test` |
| `crates/vect-lift/src/x86/shift.rs` | `shl`, `shr`, `sar` |
| `crates/vect-lift/src/x86/control.rs` | `jmp`, `jcc`, `call`, `ret` |
| `crates/vect-lift/tests/regfile_test.rs` | отображение регистров и субрегистров |
| `crates/vect-lift/tests/oracle/mod.rs` | харнесс дифференциального оракула |
| `crates/vect-lift/tests/oracle_mode64.rs` | оракул, 64-битный режим |
| `crates/vect-lift/tests/oracle_mode32.rs` | оракул, 32-битный режим |

---

## Task 1: Варноды

**Files:**
- Create: `crates/vect-ir/src/varnode.rs`
- Modify: `crates/vect-ir/src/lib.rs`
- Test: `crates/vect-ir/tests/varnode_test.rs`

**Interfaces:**
- Consumes: ничего.
- Produces: `vect_ir::{Space, Varnode}`; `Varnode::{reg, temp, constant, ram}`, `Varnode::{end, overlaps, contains}`. Используется задачами 2–12.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-ir/tests/varnode_test.rs`:

```rust
use vect_ir::{Space, Varnode};

#[test]
fn subregisters_of_one_register_overlap_by_construction() {
    // Вся идея варнода: AL, AH, AX, EAX и RAX — не пять сущностей, а пять
    // окон в один регистровый файл. Перекрытие тогда считается, а не
    // перечисляется таблицей особых случаев.
    let rax = Varnode::reg(0, 8);
    let eax = Varnode::reg(0, 4);
    let ax = Varnode::reg(0, 2);
    let al = Varnode::reg(0, 1);
    let ah = Varnode::reg(1, 1);

    assert!(rax.overlaps(&eax));
    assert!(rax.contains(&al));
    assert!(rax.contains(&ah));
    assert!(ax.overlaps(&al));
    assert!(ax.overlaps(&ah));
    assert!(!al.overlaps(&ah), "AL и AH — соседние байты, а не один");
}

#[test]
fn different_registers_do_not_overlap() {
    let rax = Varnode::reg(0, 8);
    let rcx = Varnode::reg(8, 8);

    assert!(!rax.overlaps(&rcx));
    assert_eq!(rax.end(), 8);
}

#[test]
fn spaces_are_disjoint_even_at_the_same_offset() {
    // Смещение 0 в регистровом файле и адрес 0 в памяти — разные вещи.
    let reg = Varnode::reg(0, 8);
    let ram = Varnode::ram(0, 8);

    assert!(!reg.overlaps(&ram));
    assert_ne!(reg, ram);
}

#[test]
fn a_constant_carries_its_value_in_the_offset() {
    let c = Varnode::constant(0x1337, 4);

    assert_eq!(c.space, Space::Const);
    assert_eq!(c.offset, 0x1337);
    assert_eq!(c.size, 4);
}

#[test]
fn temporaries_are_distinguished_by_offset() {
    assert_ne!(Varnode::temp(0, 8), Varnode::temp(8, 8));
    assert!(!Varnode::temp(0, 8).overlaps(&Varnode::temp(8, 8)));
}

#[test]
fn a_zero_sized_varnode_overlaps_nothing_even_from_inside() {
    // Ловушка полуоткрытых интервалов: у края формула и так даёт «нет», а
    // строго внутри — ложное «да». Поэтому проверяется именно середина.
    let whole = Varnode::reg(0, 8);
    let empty_inside = Varnode::reg(4, 0);

    assert!(!whole.overlaps(&empty_inside));
    assert!(!empty_inside.overlaps(&whole));
    assert!(!whole.contains(&empty_inside));
}

#[test]
fn a_varnode_overlaps_and_contains_itself() {
    let vn = Varnode::reg(0, 8);
    assert!(vn.overlaps(&vn));
    assert!(vn.contains(&vn));
}

#[test]
fn containment_includes_the_shared_end() {
    // Полуоткрытый интервал: `[4,8)` лежит в `[0,8)`, хотя концы совпадают.
    let whole = Varnode::reg(0, 8);
    let tail = Varnode::reg(4, 4);

    assert!(whole.contains(&tail));
    assert!(!tail.contains(&whole));
}

#[test]
fn an_address_at_the_top_of_the_space_saturates_instead_of_wrapping() {
    // Ровно тот случай, ради которого `end()` насыщает: адрес `Ram` приходит
    // из файла, и ничто не мешает ему стоять у самого потолка.
    let high = Varnode::ram(u64::MAX - 2, 8);

    assert_eq!(high.end(), u64::MAX);
    assert!(high.overlaps(&Varnode::ram(u64::MAX - 1, 1)));
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-ir --test varnode_test`
Expected: FAIL — `unresolved import vect_ir::Varnode`.

- [ ] **Step 3: Реализовать**

`crates/vect-ir/src/varnode.rs`:

```rust
/// Где живёт величина.
///
/// Пространства не пересекаются между собой: смещение 0 в регистровом файле и
/// адрес 0 в памяти — разные варноды, и никакая арифметика их не сближает.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Space {
    /// Регистровый файл. `offset` — смещение в байтах внутри файла, а не номер
    /// регистра: именно поэтому AL, AH, AX, EAX и RAX перестают быть пятью
    /// сущностями и становятся пятью окнами.
    Register,
    /// Слот кадра, адресуемый относительно его начала.
    ///
    /// В A2 не порождается ничем: лифтер работает со стеком через `Ram` по
    /// вычисленному адресу. Пространство заведено здесь, потому что кадр
    /// восстанавливает стадия A3, и заводить его тогда означало бы менять тип,
    /// на который к тому моменту сошлётся весь анализ.
    Stack,
    /// Память по вычисленному адресу.
    Ram,
    /// Константа. `offset` — само значение, а не адрес.
    Const,
    /// Временная величина внутри одной инструкции: то, чему в машине нет имени.
    Temp,
}

/// Атом промежуточного представления: `(пространство, смещение, размер)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Varnode {
    pub space: Space,
    /// Для `Const` — значение; для остальных пространств — смещение в байтах.
    pub offset: u64,
    /// Размер в байтах.
    pub size: u16,
}

impl Varnode {
    pub fn reg(offset: u64, size: u16) -> Self {
        Self { space: Space::Register, offset, size }
    }

    pub fn temp(offset: u64, size: u16) -> Self {
        Self { space: Space::Temp, offset, size }
    }

    pub fn ram(offset: u64, size: u16) -> Self {
        Self { space: Space::Ram, offset, size }
    }

    pub fn constant(value: u64, size: u16) -> Self {
        Self { space: Space::Const, offset: value, size }
    }

    /// Первое смещение за концом варнода.
    ///
    /// `saturating`, потому что `offset` у `Ram` — настоящий адрес, который
    /// может стоять у самого потолка адресного пространства.
    pub fn end(&self) -> u64 {
        self.offset.saturating_add(u64::from(self.size))
    }

    /// Пересекаются ли два варнода хотя бы одним байтом.
    ///
    /// Разные пространства не пересекаются никогда, даже при совпадающих
    /// смещениях.
    ///
    /// Варнод нулевого размера не пересекается ни с чем, и проверка на это
    /// стоит здесь не для красоты: обычная формула полуоткрытых интервалов
    /// `a.start < b.end && b.start < a.end` молча предполагает, что оба
    /// интервала непусты, и на пустом даёт ложное «да» — но только если он
    /// стоит строго внутри другого, а не у края. То есть ошибка проявляется
    /// не на границе, где её ищут, а в середине.
    pub fn overlaps(&self, other: &Varnode) -> bool {
        self.size != 0
            && other.size != 0
            && self.space == other.space
            && self.offset < other.end()
            && other.offset < self.end()
    }

    /// Лежит ли `other` целиком внутри `self`.
    ///
    /// Варнод нулевого размера не содержится ни в чём и не содержит ничего:
    /// он не обозначает ни одного байта, и трактовать его как пустое
    /// подмножество значило бы отвечать «да» на вопрос, которого IR не
    /// задаёт.
    pub fn contains(&self, other: &Varnode) -> bool {
        self.size != 0
            && other.size != 0
            && self.space == other.space
            && other.offset >= self.offset
            && other.end() <= self.end()
    }
}
```

Добавить в `crates/vect-ir/src/lib.rs`:

```rust
mod varnode;

pub use varnode::{Space, Varnode};
```

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-ir --test varnode_test`
Expected: PASS — девять тестов.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-ir
git commit -m "Varnodes: five windows into one register file, not five registers"
```

---

## Task 2: Опкоды и арена операций

**Files:**
- Create: `crates/vect-ir/src/op.rs`
- Modify: `crates/vect-ir/src/lib.rs`
- Test: `crates/vect-ir/tests/funcir_test.rs`

**Interfaces:**
- Consumes: `Varnode` (задача 1).
- Produces: `vect_ir::{OpCode, Op, OpId, FuncIr}`; `Op::{new, with_output}`, `FuncIr::{new, push, len, is_empty, op, ops, ops_at}`. Используется задачами 3–12.

**Про набор опкодов.** Это подмножество инвентаря P-Code — ровно то, что нужно двадцати мнемоникам стадии A2. Остальные приезжают вместе со своими инструкциями; заводить их заранее значит заводить мёртвый код, которого нечем проверить.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-ir/tests/funcir_test.rs`:

```rust
use vect_ir::{FuncIr, Op, OpCode, Varnode};

#[test]
fn an_operation_records_its_inputs_and_output() {
    let sum = Varnode::reg(0, 8);
    let op = Op::with_output(
        OpCode::IntAdd,
        sum,
        &[Varnode::reg(0, 8), Varnode::constant(1, 8)],
    );

    assert_eq!(op.code, OpCode::IntAdd);
    assert_eq!(op.output, Some(sum));
    assert_eq!(op.inputs.len(), 2);
}

#[test]
fn a_store_has_no_output() {
    let op = Op::new(
        OpCode::Store,
        &[Varnode::reg(32, 8), Varnode::reg(0, 8)],
    );

    assert_eq!(op.output, None);
}

#[test]
fn the_arena_keeps_operations_in_the_order_they_were_pushed() {
    let mut ir = FuncIr::new();
    let a = ir.push(0x1000, Op::with_output(OpCode::Copy, Varnode::temp(0, 8), &[Varnode::reg(0, 8)]));
    let b = ir.push(0x1000, Op::with_output(OpCode::IntAdd, Varnode::reg(0, 8), &[Varnode::temp(0, 8), Varnode::constant(1, 8)]));

    assert_eq!(ir.len(), 2);
    assert_eq!(ir.op(a).code, OpCode::Copy);
    assert_eq!(ir.op(b).code, OpCode::IntAdd);
    assert_eq!(ir.ops().count(), 2);
}

#[test]
fn operations_remember_which_instruction_produced_them() {
    // Одна инструкция даёт несколько операций, и карта «операция → адрес»
    // это то, чем позже живёт синхронизация видов: клик по строке находит
    // породившие её байты.
    let mut ir = FuncIr::new();
    ir.push(0x1000, Op::with_output(OpCode::IntSub, Varnode::temp(0, 8), &[Varnode::reg(0, 8), Varnode::reg(8, 8)]));
    ir.push(0x1000, Op::with_output(OpCode::IntEqual, Varnode::reg(131, 1), &[Varnode::temp(0, 8), Varnode::constant(0, 8)]));
    ir.push(0x1004, Op::new(OpCode::Return, &[]));

    assert_eq!(ir.ops_at(0x1000).count(), 2);
    assert_eq!(ir.ops_at(0x1004).count(), 1);
    assert_eq!(ir.ops_at(0x2000).count(), 0);
}

#[test]
fn a_fresh_arena_is_empty() {
    let ir = FuncIr::new();
    assert!(ir.is_empty());
    assert_eq!(ir.len(), 0);
}

#[test]
fn addr_of_gives_back_the_address_an_operation_was_pushed_with() {
    let mut ir = FuncIr::new();
    let a = ir.push(0x1000, Op::new(OpCode::Return, &[]));
    let b = ir.push(0x2000, Op::new(OpCode::Return, &[]));

    assert_eq!(ir.addr_of(a), 0x1000);
    assert_eq!(ir.addr_of(b), 0x2000);
}

/// Каждый опкод перечня — ровно один раз.
///
/// Список здесь дублирует перечисление намеренно: он существует, чтобы
/// добавленный опкод сломал компиляцию этого теста, если его забыли
/// классифицировать. Обе проверки ниже — ручные классификации над одним
/// перечнем, и опкод, попавший в одну и забытый в другой, — ровно тот дефект,
/// который такая форма провоцирует.
const ALL: &[OpCode] = &[
    OpCode::Copy,
    OpCode::IntAdd,
    OpCode::IntSub,
    OpCode::IntMult,
    OpCode::IntNegate,
    OpCode::IntNot,
    OpCode::IntAnd,
    OpCode::IntOr,
    OpCode::IntXor,
    OpCode::IntLeft,
    OpCode::IntRight,
    OpCode::IntSRight,
    OpCode::IntEqual,
    OpCode::IntNotEqual,
    OpCode::IntLess,
    OpCode::IntSLess,
    OpCode::IntLessEqual,
    OpCode::IntSLessEqual,
    OpCode::IntCarry,
    OpCode::IntSCarry,
    OpCode::IntSBorrow,
    OpCode::IntZExt,
    OpCode::IntSExt,
    OpCode::SubPiece,
    OpCode::BoolAnd,
    OpCode::BoolOr,
    OpCode::BoolNot,
    OpCode::Load,
    OpCode::Store,
    OpCode::Branch,
    OpCode::CBranch,
    OpCode::BranchInd,
    OpCode::Call,
    OpCode::CallInd,
    OpCode::Return,
    OpCode::Intrinsic,
];

#[test]
fn exactly_the_control_and_store_opcodes_have_no_output() {
    let without: Vec<OpCode> = ALL.iter().copied().filter(|c| !c.has_output()).collect();

    assert_eq!(
        without,
        vec![
            OpCode::Store,
            OpCode::Branch,
            OpCode::CBranch,
            OpCode::BranchInd,
            OpCode::Call,
            OpCode::CallInd,
            OpCode::Return,
        ]
    );
}

#[test]
fn every_predicate_produces_a_value_and_no_other_opcode_claims_to() {
    let predicates: Vec<OpCode> = ALL.iter().copied().filter(|c| c.is_predicate()).collect();

    assert_eq!(
        predicates,
        vec![
            OpCode::IntEqual,
            OpCode::IntNotEqual,
            OpCode::IntLess,
            OpCode::IntSLess,
            OpCode::IntLessEqual,
            OpCode::IntSLessEqual,
            OpCode::IntCarry,
            OpCode::IntSCarry,
            OpCode::IntSBorrow,
            OpCode::BoolAnd,
            OpCode::BoolOr,
            OpCode::BoolNot,
        ]
    );

    // Предикат, который ничего не возвращает, — противоречие: две
    // классификации обязаны быть согласованы, а не просто каждая верна.
    for code in predicates {
        assert!(code.has_output(), "{code:?} — предикат без выхода");
    }
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-ir --test funcir_test`
Expected: FAIL — `unresolved import vect_ir::FuncIr`.

- [ ] **Step 3: Реализовать**

`crates/vect-ir/src/op.rs`:

```rust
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

    /// Операция, семантику которой представление намеренно не описывает:
    /// `out = intrinsic(in0..)`.
    ///
    /// Существует, чтобы инструкция, чью семантику моделировать невыгодно,
    /// попадала в IR как непрозрачный узел с честно перечисленными входами и
    /// выходом, а не выпадала из него молча. Какие именно инструкции это
    /// заслуживают — вопрос лифтера, и решается он там; здесь это просто
    /// опкод, о котором известно, что вычислить его нельзя.
    ///
    /// Один выход, потому что [`Op::output`] один. Инструкции, которым нужно
    /// несколько, появятся не раньше A2b, и тогда же выяснится, что дешевле —
    /// расширить `Op` или выдавать по узлу на выход.
    ///
    /// В A2 не порождается ничем; объявлена сейчас, потому что лифтер
    /// сопоставляет этот перечень исчерпывающе, и добавленный позже вариант
    /// сломал бы каждое такое сопоставление.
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
```

Добавить в `crates/vect-ir/src/lib.rs`:

```rust
mod op;

pub use op::{FuncIr, Op, OpCode, OpId};
```

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-ir --test funcir_test`
Expected: PASS — восемь тестов.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-ir
git commit -m "The opcode inventory A2 can actually prove, and the arena that holds it"
```

---

## Task 3: Интерпретатор — вычисления

**Files:**
- Create: `crates/vect-vir-interp/Cargo.toml`
- Create: `crates/vect-vir-interp/src/lib.rs`
- Create: `crates/vect-vir-interp/src/eval.rs`
- Modify: `Cargo.toml` (объявить крейт в `[workspace.dependencies]`)
- Test: `crates/vect-vir-interp/tests/arith_test.rs`

**Interfaces:**
- Consumes: `vect_ir::{FuncIr, Op, OpCode, Space, Varnode}`.
- Produces: `vect_vir_interp::{Machine, InterpError}`; `Machine::{new, read, write, step_op}`. Используется задачами 4, 6–12.

**Почему интерпретатор вообще.** Он не для продакшена. Он существует, чтобы оракул мог спросить «что делает поднятая семантика» и сравнить с тем, что делает настоящий процессор через remu64. Позже он же бесплатно достанется деобфускации: константное свёртывание и детект opaque-предикатов — это ровно «выполни кусок VIR на конкретных входах».

- [ ] **Step 1: Написать падающий тест**

`crates/vect-vir-interp/tests/arith_test.rs`:

```rust
use vect_ir::{Op, OpCode, Varnode};
use vect_vir_interp::Machine;

/// Прогнать одну операцию на машине с заданными начальными значениями.
fn run(op: Op, init: &[(Varnode, u64)]) -> Machine {
    let mut m = Machine::new(256);
    for (vn, value) in init {
        m.write(vn, *value).expect("начальная запись");
    }
    m.step_op(&op).expect("операция исполняется");
    m
}

#[test]
fn addition_wraps_at_the_operand_width_not_at_64_bits() {
    let out = Varnode::reg(0, 4);
    let m = run(
        Op::with_output(OpCode::IntAdd, out, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0xFFFF_FFFF)],
    );
    assert_eq!(m.read(&out).unwrap(), 0);
}

#[test]
fn carry_is_computed_as_a_separate_predicate() {
    // Флаг — не побочный эффект сложения, а отдельная операция в отдельный
    // варнод. Ровно это делает семантику честной, а вывод — пока нечитаемым;
    // схлопывать цепочки флагов будет стадия A3.
    let cf = Varnode::reg(128, 1);
    let m = run(
        Op::with_output(OpCode::IntCarry, cf, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0xFFFF_FFFF)],
    );
    assert_eq!(m.read(&cf).unwrap(), 1);

    let m = run(
        Op::with_output(OpCode::IntCarry, cf, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0)],
    );
    assert_eq!(m.read(&cf).unwrap(), 0);
}

#[test]
fn signed_overflow_differs_from_carry() {
    let of = Varnode::reg(133, 1);
    // 0x7FFF_FFFF + 1 переполняет знаково, но не беззнаково.
    let m = run(
        Op::with_output(OpCode::IntSCarry, of, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0x7FFF_FFFF)],
    );
    assert_eq!(m.read(&of).unwrap(), 1);

    let cf = Varnode::reg(128, 1);
    let m = run(
        Op::with_output(OpCode::IntCarry, cf, &[Varnode::reg(0, 4), Varnode::constant(1, 4)]),
        &[(Varnode::reg(0, 4), 0x7FFF_FFFF)],
    );
    assert_eq!(m.read(&cf).unwrap(), 0);
}

#[test]
fn signed_and_unsigned_comparison_disagree_where_they_should() {
    let p = Varnode::temp(0, 1);
    let minus_one = Varnode::constant(0xFFFF_FFFF, 4);
    let one = Varnode::constant(1, 4);

    let m = run(Op::with_output(OpCode::IntLess, p, &[minus_one, one]), &[]);
    assert_eq!(m.read(&p).unwrap(), 0, "беззнаково 0xFFFFFFFF больше единицы");

    let m = run(Op::with_output(OpCode::IntSLess, p, &[minus_one, one]), &[]);
    assert_eq!(m.read(&p).unwrap(), 1, "знаково это -1, и она меньше");
}

#[test]
fn arithmetic_shift_right_preserves_the_sign_bit() {
    let out = Varnode::temp(0, 4);
    let m = run(
        Op::with_output(OpCode::IntSRight, out, &[Varnode::constant(0x8000_0000, 4), Varnode::constant(4, 4)]),
        &[],
    );
    assert_eq!(m.read(&out).unwrap(), 0xF800_0000);

    let m = run(
        Op::with_output(OpCode::IntRight, out, &[Varnode::constant(0x8000_0000, 4), Varnode::constant(4, 4)]),
        &[],
    );
    assert_eq!(m.read(&out).unwrap(), 0x0800_0000);
}

#[test]
fn zero_and_sign_extension_differ_on_a_negative_value() {
    let out = Varnode::temp(0, 8);
    let byte = Varnode::constant(0xFF, 1);

    let m = run(Op::with_output(OpCode::IntZExt, out, &[byte]), &[]);
    assert_eq!(m.read(&out).unwrap(), 0xFF);

    let m = run(Op::with_output(OpCode::IntSExt, out, &[byte]), &[]);
    assert_eq!(m.read(&out).unwrap(), 0xFFFF_FFFF_FFFF_FFFF);
}

#[test]
fn subpiece_takes_the_bytes_it_is_told_to() {
    let out = Varnode::temp(0, 1);
    let m = run(
        Op::with_output(OpCode::SubPiece, out, &[Varnode::constant(0x1122_3344, 4), Varnode::constant(1, 4)]),
        &[],
    );
    assert_eq!(m.read(&out).unwrap(), 0x33, "один байт от младшего края");
}

#[test]
fn writing_a_subregister_leaves_its_neighbour_alone() {
    // AH не должен трогать AL. Это то, ради чего варноды устроены как окна.
    let mut m = Machine::new(256);
    m.write(&Varnode::reg(0, 2), 0x1234).unwrap();
    m.write(&Varnode::reg(1, 1), 0xFF).unwrap();

    assert_eq!(m.read(&Varnode::reg(0, 1)).unwrap(), 0x34);
    assert_eq!(m.read(&Varnode::reg(1, 1)).unwrap(), 0xFF);
    assert_eq!(m.read(&Varnode::reg(0, 2)).unwrap(), 0xFF34);
}

#[test]
fn a_constant_cannot_be_written_to() {
    let mut m = Machine::new(256);
    assert!(m.write(&Varnode::constant(5, 4), 7).is_err());
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-vir-interp --test arith_test`
Expected: FAIL — крейта нет.

- [ ] **Step 3: Создать `crates/vect-vir-interp/Cargo.toml`**

```toml
[package]
name = "vect-vir-interp"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
authors.workspace      = true
license.workspace      = true
publish.workspace      = true

[dependencies]
vect-ir.workspace    = true
rustc-hash.workspace = true
thiserror.workspace  = true
```

И объявить крейт в корневом `Cargo.toml`, в `[workspace.dependencies]`:

```toml
vect-vir-interp = { path = "crates/vect-vir-interp" }
```

- [ ] **Step 4: Реализовать вычисление операции**

`crates/vect-vir-interp/src/eval.rs`:

```rust
use vect_ir::OpCode;

/// Оставить только младшие `size` байт.
///
/// Вся арифметика внутри интерпретатора идёт на `u64`, а ширина операнда
/// применяется маской на входе и выходе. Отдельные типы под каждую ширину дали
/// бы восемь копий одного кода.
pub(crate) fn mask(value: u64, size: u16) -> u64 {
    match size {
        0 => 0,
        s if s >= 8 => value,
        s => value & ((1u64 << (u32::from(s) * 8)) - 1),
    }
}

/// Расширить знаковое значение шириной `size` до полных 64 бит.
pub(crate) fn sign_extend(value: u64, size: u16) -> u64 {
    if size == 0 || size >= 8 {
        return value;
    }
    let bits = u32::from(size) * 8;
    let sign = 1u64 << (bits - 1);
    let v = mask(value, size);
    if v & sign != 0 { v | !((1u64 << bits) - 1) } else { v }
}

/// Вычислить операцию с одним или двумя входами.
///
/// Возвращает `None` для опкодов, которые вычислением не описываются — памяти
/// и управления: у них есть побочный эффект, и они обрабатываются в `Machine`.
pub(crate) fn eval(code: OpCode, a: u64, b: u64, in_size: u16, out_size: u16) -> Option<u64> {
    let sa = sign_extend(a, in_size);
    let sb = sign_extend(b, in_size);

    let value = match code {
        OpCode::Copy => a,

        OpCode::IntAdd => a.wrapping_add(b),
        OpCode::IntSub => a.wrapping_sub(b),
        OpCode::IntMult => a.wrapping_mul(b),
        OpCode::IntNegate => 0u64.wrapping_sub(a),
        OpCode::IntNot => !a,
        OpCode::IntAnd => a & b,
        OpCode::IntOr => a | b,
        OpCode::IntXor => a ^ b,

        // Сдвиг на величину, не меньшую ширины, даёт ноль — а не то, что
        // сделал бы `<<` в Rust, где это паника в debug. Маскирование счётчика
        // под правила x86 — работа лифтера, не интерпретатора: здесь
        // семантика опкода, там семантика инструкции.
        OpCode::IntLeft => {
            let bits = u64::from(in_size) * 8;
            if b >= bits { 0 } else { a << b }
        }
        OpCode::IntRight => {
            let bits = u64::from(in_size) * 8;
            if b >= bits { 0 } else { mask(a, in_size) >> b }
        }
        OpCode::IntSRight => {
            let bits = u64::from(in_size) * 8;
            if b >= bits {
                // Скобки обязательны: `as` связывает крепче, чем `<`, но
                // сравнение с приведением парсер без них не берёт.
                if (sa as i64) < 0 { u64::MAX } else { 0 }
            } else {
                ((sa as i64) >> b) as u64
            }
        }

        OpCode::IntEqual => u64::from(mask(a, in_size) == mask(b, in_size)),
        OpCode::IntNotEqual => u64::from(mask(a, in_size) != mask(b, in_size)),
        OpCode::IntLess => u64::from(mask(a, in_size) < mask(b, in_size)),
        OpCode::IntLessEqual => u64::from(mask(a, in_size) <= mask(b, in_size)),
        OpCode::IntSLess => u64::from((sa as i64) < (sb as i64)),
        OpCode::IntSLessEqual => u64::from((sa as i64) <= (sb as i64)),

        // Перенос беззнакового сложения.
        OpCode::IntCarry => {
            let (_, carry) = mask(a, in_size).overflowing_add(mask(b, in_size));
            let sum = mask(a, in_size).wrapping_add(mask(b, in_size));
            u64::from(carry || mask(sum, in_size) != sum)
        }
        // Переполнение знакового сложения.
        OpCode::IntSCarry => {
            let sum = sign_extend(mask(a, in_size).wrapping_add(mask(b, in_size)), in_size);
            u64::from((sa as i64).checked_add(sb as i64).is_none_or(|r| r != sum as i64))
        }
        // Переполнение знакового вычитания.
        OpCode::IntSBorrow => {
            let diff = sign_extend(mask(a, in_size).wrapping_sub(mask(b, in_size)), in_size);
            u64::from((sa as i64).checked_sub(sb as i64).is_none_or(|r| r != diff as i64))
        }

        OpCode::IntZExt => mask(a, in_size),
        OpCode::IntSExt => sign_extend(a, in_size),
        OpCode::SubPiece => {
            let shift = b.saturating_mul(8);
            if shift >= 64 { 0 } else { a >> shift }
        }

        OpCode::BoolAnd => u64::from(a != 0 && b != 0),
        OpCode::BoolOr => u64::from(a != 0 || b != 0),
        OpCode::BoolNot => u64::from(a == 0),

        OpCode::Load
        | OpCode::Store
        | OpCode::Branch
        | OpCode::CBranch
        | OpCode::BranchInd
        | OpCode::Call
        | OpCode::CallInd
        | OpCode::Return
        | OpCode::Intrinsic => return None,
    };

    Some(mask(value, out_size))
}
```

- [ ] **Step 5: Реализовать машину**

`crates/vect-vir-interp/src/lib.rs`:

```rust
//! Интерпретатор VIR-Low.
//!
//! Не для продакшена. Он существует, чтобы оракул мог спросить «что делает
//! поднятая семантика» и сравнить ответ с настоящим процессором через remu64.
//! Позже он же достаётся деобфускации: константное свёртывание и детект
//! opaque-предикатов — это ровно «выполни кусок VIR на конкретных входах».

#![forbid(unsafe_code)]

mod eval;

use rustc_hash::FxHashMap;
use vect_ir::{Op, OpCode, Space, Varnode};

use eval::{eval, mask};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InterpError {
    #[error("cannot write to a constant")]
    WriteToConstant,
    #[error("varnode at {offset:#x}+{size} is past the end of the register file")]
    RegisterOutOfRange { offset: u64, size: u16 },
    #[error("unmapped memory at {addr:#x}")]
    Unmapped { addr: u64 },
    #[error("{code:?} expects {expected} inputs, got {got}")]
    Arity { code: OpCode, expected: usize, got: usize },
    #[error("{0:?} has no output varnode")]
    MissingOutput(OpCode),
    #[error("{0:?} is not modelled by this interpreter")]
    Unsupported(OpCode),
}

/// Состояние, на котором исполняется VIR.
///
/// Регистровый файл — плоский массив байтов, и это то, что делает субрегистры
/// бесплатными: запись в AH это запись одного байта по смещению 1, а не
/// особый случай.
pub struct Machine {
    regs: Vec<u8>,
    /// Байты памяти. Разреженно: оракул подаёт единицы страниц, а не
    /// адресное пространство.
    ram: FxHashMap<u64, u8>,
    temps: FxHashMap<u64, u64>,
    /// Куда идти дальше, если операция управления это задала.
    next: Option<u64>,
}

impl Machine {
    /// Машина с регистровым файлом в `reg_bytes` байт.
    pub fn new(reg_bytes: usize) -> Self {
        Self {
            regs: vec![0; reg_bytes],
            ram: FxHashMap::default(),
            temps: FxHashMap::default(),
            next: None,
        }
    }

    /// Куда передала управление последняя исполненная операция ветвления.
    pub fn taken_branch(&self) -> Option<u64> {
        self.next
    }

    pub fn clear_branch(&mut self) {
        self.next = None;
    }

    /// Прочитать варнод.
    pub fn read(&self, vn: &Varnode) -> Result<u64, InterpError> {
        match vn.space {
            Space::Const => Ok(mask(vn.offset, vn.size)),
            Space::Temp => Ok(mask(self.temps.get(&vn.offset).copied().unwrap_or(0), vn.size)),
            Space::Register | Space::Stack => {
                let start = usize::try_from(vn.offset)
                    .map_err(|_| InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let end = start
                    .checked_add(usize::from(vn.size))
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let bytes = self
                    .regs
                    .get(start..end)
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                Ok(le_bytes_to_u64(bytes))
            }
            Space::Ram => {
                let mut value = 0u64;
                for i in 0..u64::from(vn.size) {
                    let at = vn.offset.checked_add(i).ok_or(InterpError::Unmapped { addr: vn.offset })?;
                    let byte = *self.ram.get(&at).ok_or(InterpError::Unmapped { addr: at })?;
                    value |= u64::from(byte) << (i * 8);
                }
                Ok(value)
            }
        }
    }

    /// Записать варнод. Константа не записывается.
    pub fn write(&mut self, vn: &Varnode, value: u64) -> Result<(), InterpError> {
        let value = mask(value, vn.size);
        match vn.space {
            Space::Const => Err(InterpError::WriteToConstant),
            Space::Temp => {
                self.temps.insert(vn.offset, value);
                Ok(())
            }
            Space::Register | Space::Stack => {
                let start = usize::try_from(vn.offset)
                    .map_err(|_| InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let end = start
                    .checked_add(usize::from(vn.size))
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                let slot = self
                    .regs
                    .get_mut(start..end)
                    .ok_or(InterpError::RegisterOutOfRange { offset: vn.offset, size: vn.size })?;
                for (i, byte) in slot.iter_mut().enumerate() {
                    *byte = (value >> (i * 8)) as u8;
                }
                Ok(())
            }
            Space::Ram => {
                // Запись в неотображённую память — ошибка, ровно как чтение.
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
                    let at = vn
                        .offset
                        .checked_add(i)
                        .ok_or(InterpError::Unmapped { addr: vn.offset })?;
                    if !self.ram.contains_key(&at) {
                        return Err(InterpError::Unmapped { addr: at });
                    }
                }
                for i in 0..u64::from(vn.size) {
                    // Повторный `checked_add` вместо запомненного списка
                    // адресов: цикл выше уже доказал, что ни одно сложение не
                    // переполнится, а выделение памяти ради восьми чисел здесь
                    // не окупается.
                    let at = vn
                        .offset
                        .checked_add(i)
                        .ok_or(InterpError::Unmapped { addr: vn.offset })?;
                    self.ram.insert(at, (value >> (i * 8)) as u8);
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
                let value = self.read(&Varnode::ram(addr, out.size))?;
                self.write(&out, value)
            }
            OpCode::Store => {
                self.arity(op, 2)?;
                let addr = self.input(op, 0)?;
                let value = self.input(op, 1)?;
                let size = op.inputs[1].size;
                self.write(&Varnode::ram(addr, size), value)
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
            OpCode::Intrinsic => Err(InterpError::Unsupported(op.code)),
            code => {
                let out = op.output.ok_or(InterpError::MissingOutput(code))?;
                let a = self.input(op, 0)?;
                let in_size = op.inputs[0].size;
                let b = if op.inputs.len() > 1 { self.input(op, 1)? } else { 0 };
                let value = eval(code, a, b, in_size, out.size)
                    .ok_or(InterpError::Unsupported(code))?;
                self.write(&out, value)
            }
        }
    }

    fn input(&self, op: &Op, i: usize) -> Result<u64, InterpError> {
        let vn = op.inputs.get(i).ok_or(InterpError::Arity {
            code: op.code,
            expected: i + 1,
            got: op.inputs.len(),
        })?;
        self.read(vn)
    }

    fn arity(&self, op: &Op, expected: usize) -> Result<(), InterpError> {
        if op.inputs.len() == expected {
            Ok(())
        } else {
            Err(InterpError::Arity { code: op.code, expected, got: op.inputs.len() })
        }
    }
}

fn le_bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(8) {
        value |= u64::from(*byte) << (i * 8);
    }
    value
}
```

- [ ] **Step 6: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-vir-interp --test arith_test`
Expected: PASS — девять тестов.

Если `IntSCarry`/`IntSBorrow` расходятся с ожиданием, читать их определение в тесте, а не подгонять: это ровно тот флаг, который x86 зовёт OF, и его смысл — «знаковый результат не помещается», а не «был перенос».

- [ ] **Step 7: Коммит**

```bash
git add crates/vect-vir-interp Cargo.toml
git commit -m "A VIR interpreter that exists so an oracle can ask it questions"
```

---

## Task 4: Интерпретатор — память и ветвления

**Files:**
- Test: `crates/vect-vir-interp/tests/memory_test.rs`

**Interfaces:**
- Consumes: `Machine` (задача 3).
- Produces: ничего нового — задача доказывает уже написанное.

**Почему отдельной задачей.** Задача 3 сдала вычисления; здесь проверяются побочные эффекты — единственная часть интерпретатора, где ошибка не видна в возвращаемом значении. Ревьюер может принять одно и отвергнуть другое.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-vir-interp/tests/memory_test.rs`:

```rust
use vect_ir::{Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine};

#[test]
fn a_store_then_a_load_round_trips_through_memory() {
    let mut m = Machine::new(256);
    // Ровно четыре байта: пятый обязан остаться неотображённым, иначе
    // проверка ниже ничего не докажет.
    m.map(0x2000, 4);

    let addr = Varnode::reg(32, 8);
    m.write(&addr, 0x2000).unwrap();
    m.write(&Varnode::reg(0, 4), 0xDEAD_BEEF).unwrap();

    m.step_op(&Op::new(OpCode::Store, &[addr, Varnode::reg(0, 4)])).unwrap();

    let out = Varnode::reg(8, 4);
    m.step_op(&Op::with_output(OpCode::Load, out, &[addr])).unwrap();

    assert_eq!(m.read(&out).unwrap(), 0xDEAD_BEEF);

    // Обратный ход сам по себе слеп к одинаковой ошибке в обе стороны: если бы
    // и `Store`, и `Load` брали ширину адресного операнда вместо ширины
    // значения, восемь байт легли бы и восемь же прочитались, а маска на
    // записи в четырёхбайтовый регистр срезала бы разницу. Поэтому проверяется
    // ещё и то, что за краем значения не записано ничего.
    assert!(
        m.read(&Varnode::ram(0x2004, 1)).is_err(),
        "запись четырёх байт не должна трогать пятый"
    );
}

#[test]
fn memory_is_little_endian() {
    let mut m = Machine::new(256);
    m.map(0x2000, 8);
    let addr = Varnode::reg(32, 8);
    m.write(&addr, 0x2000).unwrap();
    m.write(&Varnode::reg(0, 4), 0x1122_3344).unwrap();

    m.step_op(&Op::new(OpCode::Store, &[addr, Varnode::reg(0, 4)])).unwrap();

    assert_eq!(m.read(&Varnode::ram(0x2000, 1)).unwrap(), 0x44);
    assert_eq!(m.read(&Varnode::ram(0x2003, 1)).unwrap(), 0x11);
}

#[test]
fn reading_unmapped_memory_is_an_error_not_a_zero() {
    // Ноль был бы правдоподобным и неверным ответом: оракул сравнивает нас с
    // эмулятором, у которого неотображённое чтение — отказ, и тихий ноль
    // превратил бы расхождение в совпадение.
    let m = Machine::new(256);
    assert_eq!(
        m.read(&Varnode::ram(0x9999, 1)),
        Err(InterpError::Unmapped { addr: 0x9999 })
    );
}

#[test]
fn writing_unmapped_memory_is_refused_and_leaves_the_mapped_part_alone() {
    // Симметричная пара к проверке чтения — и заодно единственное место, где
    // защита на записи вообще достижима. Без этого теста её можно было бы
    // удалить, и ни один тест бы не упал: «ничего не сломала» и «никогда не
    // выполняется» выглядят одинаково.
    let mut m = Machine::new(256);
    m.map(0x2000, 4);

    let addr = Varnode::reg(32, 8);
    m.write(&addr, 0x2000).unwrap();
    m.write(&Varnode::reg(0, 8), 0xAAAA_AAAA_AAAA_AAAA).unwrap();

    // Восемь байт туда, где отображены четыре.
    let err = m.step_op(&Op::new(OpCode::Store, &[addr, Varnode::reg(0, 8)]));
    assert_eq!(err, Err(InterpError::Unmapped { addr: 0x2004 }));

    // И отказ атомарен: отображённое начало не тронуто. Проверка не
    // косметическая — интерпретатор, испортивший половину записи и вернувший
    // ошибку, разойдётся с эмулятором, который отвергает запись целиком.
    assert_eq!(m.read(&Varnode::ram(0x2000, 4)).unwrap(), 0);
}

#[test]
fn a_conditional_branch_is_taken_only_when_the_predicate_is_set() {
    let mut m = Machine::new(256);
    let cond = Varnode::reg(131, 1);

    m.write(&cond, 0).unwrap();
    m.step_op(&Op::new(OpCode::CBranch, &[Varnode::constant(0x1000, 8), cond])).unwrap();
    assert_eq!(m.taken_branch(), None);

    m.write(&cond, 1).unwrap();
    m.step_op(&Op::new(OpCode::CBranch, &[Varnode::constant(0x1000, 8), cond])).unwrap();
    assert_eq!(m.taken_branch(), Some(0x1000));

    // А теперь то, что порядок «сначала не взят» скрывает: ложный предикат при
    // уже выставленной цели. В настоящей трассе это обычный случай, и здесь
    // проверяется, что невзятый переход её не подменяет.
    m.write(&cond, 0).unwrap();
    m.step_op(&Op::new(OpCode::CBranch, &[Varnode::constant(0x9999, 8), cond])).unwrap();
    assert_eq!(
        m.taken_branch(),
        Some(0x1000),
        "невзятый переход не должен ни ставить свою цель, ни стирать чужую"
    );
}

#[test]
fn an_unconditional_branch_is_always_taken() {
    let mut m = Machine::new(256);
    m.step_op(&Op::new(OpCode::Branch, &[Varnode::constant(0x4000, 8)])).unwrap();
    assert_eq!(m.taken_branch(), Some(0x4000));

    m.clear_branch();
    assert_eq!(m.taken_branch(), None);
}

#[test]
fn an_operation_with_too_few_inputs_is_an_error() {
    let mut m = Machine::new(256);
    let err = m.step_op(&Op::new(OpCode::Store, &[Varnode::constant(0x2000, 8)]));
    // Не `matches!` с `..`: тот пропустил бы ошибку, называющую чужой опкод
    // или бессмысленные числа, а имя теста обещает большее.
    assert_eq!(
        err,
        Err(InterpError::Arity { code: OpCode::Store, expected: 2, got: 1 })
    );
}

#[test]
fn an_intrinsic_is_refused_rather_than_guessed() {
    // AVX и прочее уходят в Intrinsic намеренно. Интерпретатор обязан
    // отказаться, а не вернуть правдоподобное число: молчаливая догадка в
    // оракуле хуже отсутствия ответа.
    let mut m = Machine::new(256);
    let err = m.step_op(&Op::with_output(
        OpCode::Intrinsic,
        Varnode::temp(0, 8),
        &[Varnode::constant(0, 8)],
    ));
    assert_eq!(err, Err(InterpError::Unsupported(OpCode::Intrinsic)));
}
```

- [ ] **Step 2: Запустить и посмотреть результат**

Run: `cargo test -p vect-vir-interp --test memory_test`

Ожидание — **не обязательно PASS**. Тесты написаны против уже сданного кода задачи 3 и существуют, чтобы найти в нём дыры. Любое падение чинится в `crates/vect-vir-interp/src/lib.rs`, а не подгонкой ожидания.

- [ ] **Step 3: Починить найденное**

Если падает — править `Machine::step_op` или `Machine::read`/`write`. Правило: побочный эффект, которого тест не ждёт, — дефект интерпретатора; ожидание, которое не описывает семантику опкода, — дефект теста, и тогда это надо сказать в отчёте, а не молча переписать.

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-vir-interp`
Expected: PASS — семнадцать тестов в двух файлах.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-vir-interp
git commit -m "Memory and branches: the interpreter's side effects, tested apart from its arithmetic"
```

---

## Task 5: Регистровый файл x86

**Files:**
- Create: `crates/vect-lift/Cargo.toml`
- Create: `crates/vect-lift/src/lib.rs`
- Create: `crates/vect-lift/src/x86/mod.rs`
- Create: `crates/vect-lift/src/x86/regfile.rs`
- Modify: `Cargo.toml`
- Test: `crates/vect-lift/tests/regfile_test.rs`

**Interfaces:**
- Consumes: `vect_ir::Varnode`, `iced_x86::Register`.
- Produces: `vect_lift::x86::regfile::{varnode_of, REG_FILE_BYTES, CF, PF, AF, ZF, SF, OF, RIP}`; `vect_lift::{Lifter, LiftError}`. Используется задачами 6–12.

**Раскладка.** Общие регистры лежат по восемь байт в **порядке кодирования x86** — `RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15`, — так что смещение равно номеру регистра, умноженному на восемь. Флаги идут по одному байту следом; каждый флаг — отдельный варнод, а не бит в слове, потому что VIR присваивает их поимённо.

**Важно, и это проверено, а не предположено.** У `remu64::Register` порядок перечисления другой (`RAX, RBX, RCX, RDX, RSI, RDI, …`). Отображение между нашими варнодами и регистрами эмулятора в задаче 6 строится **по именам**, а не по совпадению индексов — совпадения нет.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-lift/tests/regfile_test.rs`:

```rust
use iced_x86::Register as R;
use vect_ir::{Space, Varnode};
use vect_lift::x86::regfile::{self, AF, CF, OF, PF, RIP, SF, ZF};

#[test]
fn the_five_names_of_one_register_are_five_windows() {
    assert_eq!(regfile::varnode_of(R::RAX), Some(Varnode::reg(0, 8)));
    assert_eq!(regfile::varnode_of(R::EAX), Some(Varnode::reg(0, 4)));
    assert_eq!(regfile::varnode_of(R::AX), Some(Varnode::reg(0, 2)));
    assert_eq!(regfile::varnode_of(R::AL), Some(Varnode::reg(0, 1)));
}

#[test]
fn ah_is_the_second_byte_and_nothing_special() {
    // В таблице особых случаев AH обычно занимает отдельную строку. Здесь это
    // просто смещение 1 — и всё, что отсюда следует, следует само.
    let ah = regfile::varnode_of(R::AH).expect("AH");
    assert_eq!(ah, Varnode::reg(1, 1));
    assert!(Varnode::reg(0, 8).contains(&ah));
    assert!(!regfile::varnode_of(R::AL).unwrap().overlaps(&ah));
}

#[test]
fn general_registers_are_laid_out_in_encoding_order() {
    // Смещение = номер регистра * 8. Это то, что позволяет операнду ModRM
    // превращаться в варнод умножением, а не поиском по таблице.
    assert_eq!(regfile::varnode_of(R::RAX), Some(Varnode::reg(0, 8)));
    assert_eq!(regfile::varnode_of(R::RCX), Some(Varnode::reg(8, 8)));
    assert_eq!(regfile::varnode_of(R::RDX), Some(Varnode::reg(16, 8)));
    assert_eq!(regfile::varnode_of(R::RBX), Some(Varnode::reg(24, 8)));
    assert_eq!(regfile::varnode_of(R::RSP), Some(Varnode::reg(32, 8)));
    assert_eq!(regfile::varnode_of(R::RBP), Some(Varnode::reg(40, 8)));
    assert_eq!(regfile::varnode_of(R::RSI), Some(Varnode::reg(48, 8)));
    assert_eq!(regfile::varnode_of(R::RDI), Some(Varnode::reg(56, 8)));
    assert_eq!(regfile::varnode_of(R::R15), Some(Varnode::reg(120, 8)));
}

#[test]
fn the_32_bit_names_of_the_same_file_are_the_same_offsets() {
    // Ровно это делает поддержку x32 и x64 одним кодом: ESP — не другой
    // регистр, а другое окно в тот же.
    assert_eq!(regfile::varnode_of(R::ESP), Some(Varnode::reg(32, 4)));
    assert_eq!(regfile::varnode_of(R::EDI), Some(Varnode::reg(56, 4)));
    assert_eq!(regfile::varnode_of(R::SI), Some(Varnode::reg(48, 2)));
}

#[test]
fn each_flag_is_its_own_one_byte_varnode() {
    for flag in [CF, PF, AF, ZF, SF, OF] {
        assert_eq!(flag.space, Space::Register);
        assert_eq!(flag.size, 1);
    }
    // Флаги не пересекаются друг с другом и не лезут в общие регистры.
    assert!(!CF.overlaps(&ZF));
    assert!(!Varnode::reg(120, 8).overlaps(&CF));
    assert!(!CF.overlaps(&RIP));
}

#[test]
fn a_register_this_stage_does_not_model_has_no_varnode() {
    // XMM и сегментные регистры приезжают со своими инструкциями в A2b.
    // `None` честнее, чем варнод, за которым ничего нет.
    assert_eq!(regfile::varnode_of(R::XMM0), None);
    assert_eq!(regfile::varnode_of(R::None), None);
}

#[test]
fn the_instruction_pointer_narrows_like_every_other_32_bit_name() {
    let rip = regfile::varnode_of(R::RIP).expect("RIP");
    let eip = regfile::varnode_of(R::EIP).expect("EIP");

    assert_eq!(rip.size, 8);
    assert_eq!(eip.size, 4);
    assert_eq!(eip.offset, rip.offset, "EIP — окно в тот же регистр");
}

#[test]
fn no_two_modelled_varnodes_share_a_byte() {
    // Проверка на попадание в границы файла этого не ловит: неверное
    // смещение, всё ещё помещающееся в 256 байт, проходит её насквозь. А
    // дефект таблицы соответствий — это ровно строка, на которую случайно
    // нет теста.
    let mut named: Vec<(&str, Varnode)> = vec![
        ("rax", regfile::varnode_of(R::RAX).expect("RAX")),
        ("rcx", regfile::varnode_of(R::RCX).expect("RCX")),
        ("rdx", regfile::varnode_of(R::RDX).expect("RDX")),
        ("rbx", regfile::varnode_of(R::RBX).expect("RBX")),
        ("rsp", regfile::varnode_of(R::RSP).expect("RSP")),
        ("rbp", regfile::varnode_of(R::RBP).expect("RBP")),
        ("rsi", regfile::varnode_of(R::RSI).expect("RSI")),
        ("rdi", regfile::varnode_of(R::RDI).expect("RDI")),
        ("r8", regfile::varnode_of(R::R8).expect("R8")),
        ("r9", regfile::varnode_of(R::R9).expect("R9")),
        ("r10", regfile::varnode_of(R::R10).expect("R10")),
        ("r11", regfile::varnode_of(R::R11).expect("R11")),
        ("r12", regfile::varnode_of(R::R12).expect("R12")),
        ("r13", regfile::varnode_of(R::R13).expect("R13")),
        ("r14", regfile::varnode_of(R::R14).expect("R14")),
        ("r15", regfile::varnode_of(R::R15).expect("R15")),
    ];
    named.extend([("cf", CF), ("pf", PF), ("af", AF), ("zf", ZF), ("sf", SF), ("of", OF)]);
    named.push(("rip", RIP));

    for (i, (a_name, a)) in named.iter().enumerate() {
        assert!(
            a.end() <= regfile::REG_FILE_BYTES as u64,
            "{a_name} уходит за край регистрового файла"
        );
        for (b_name, b) in named.iter().skip(i + 1) {
            assert!(!a.overlaps(b), "{a_name} и {b_name} делят байт");
        }
    }
}

#[test]
fn every_modelled_varnode_fits_inside_the_declared_file() {
    for reg in [R::RAX, R::R15, R::AH, R::ESP] {
        let vn = regfile::varnode_of(reg).expect("modelled");
        assert!(vn.end() <= regfile::REG_FILE_BYTES as u64);
    }
    for flag in [CF, PF, AF, ZF, SF, OF] {
        assert!(flag.end() <= regfile::REG_FILE_BYTES as u64);
    }
    assert!(RIP.end() <= regfile::REG_FILE_BYTES as u64);
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-lift --test regfile_test`
Expected: FAIL — крейта нет.

- [ ] **Step 3: Создать `crates/vect-lift/Cargo.toml`**

```toml
[package]
name = "vect-lift"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
authors.workspace      = true
license.workspace      = true
publish.workspace      = true

[dependencies]
vect-ir.workspace   = true
iced-x86.workspace  = true
thiserror.workspace = true

[dev-dependencies]
# Оракул собирает инструкции и гоняет их через эмулятор.
iced-x86 = { workspace = true, features = ["code_asm"] }
remu64.workspace          = true
vect-vir-interp.workspace = true
```

И объявить в корневом `Cargo.toml`:

```toml
vect-lift = { path = "crates/vect-lift" }
```

- [ ] **Step 4: Реализовать раскладку**

`crates/vect-lift/src/x86/regfile.rs`:

```rust
use iced_x86::Register as R;
use vect_ir::Varnode;

/// Размер регистрового файла в байтах.
///
/// Шестнадцать общих регистров по восемь байт, затем флаги, затем `RIP`.
/// Верхняя часть оставлена под то, что приедет в A2b — векторные регистры и
/// базы сегментов, — чтобы их появление не сдвигало ничего уже написанного.
pub const REG_FILE_BYTES: usize = 256;

/// Смещение, с которого начинаются флаги.
const FLAGS_BASE: u64 = 128;

/// Флаг переноса.
pub const CF: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE, size: 1 };
/// Флаг чётности.
pub const PF: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 1, size: 1 };
/// Флаг вспомогательного переноса.
pub const AF: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 2, size: 1 };
/// Флаг нуля.
pub const ZF: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 3, size: 1 };
/// Флаг знака.
pub const SF: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 4, size: 1 };
/// Флаг переполнения.
pub const OF: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 5, size: 1 };

/// Счётчик инструкций.
pub const RIP: Varnode = Varnode { space: vect_ir::Space::Register, offset: FLAGS_BASE + 8, size: 8 };

/// Варнод регистра, или `None` для того, что стадия A2 не моделирует.
///
/// Раскладка: общий регистр номер `n` начинается по смещению `n * 8`, в
/// порядке кодирования x86. Поэтому 64-, 32-, 16- и 8-битное имя одного
/// регистра — один и тот же `offset` с разным `size`, а `AH`, `CH`, `DH` и
/// `BH` — смещение на единицу больше.
///
/// `None`, а не варнод-заглушка: регистр, за которым ничего нет, обязан
/// отказать на лифтинге, а не стать адресом, по которому лежит ноль.
pub fn varnode_of(reg: R) -> Option<Varnode> {
    if let Some(n) = gp_index(reg) {
        let size = gp_size(reg)?;
        let offset = n * 8 + if is_high_byte(reg) { 1 } else { 0 };
        return Some(Varnode::reg(offset, size));
    }
    match reg {
        R::RIP => Some(RIP),
        // То же смещение, но своя ширина — как у всякого 32-битного имени.
        // Отдать здесь восьмибайтовый `RIP` значило бы нарушить единственное
        // правило этой таблицы ради одной строки, и заметил бы это только
        // 32-битный лифтер.
        R::EIP => Some(Varnode::reg(RIP.offset, 4)),
        _ => None,
    }
}

/// Номер общего регистра в кодировке x86, независимо от ширины имени.
fn gp_index(reg: R) -> Option<u64> {
    let n = match reg {
        R::RAX | R::EAX | R::AX | R::AL | R::AH => 0,
        R::RCX | R::ECX | R::CX | R::CL | R::CH => 1,
        R::RDX | R::EDX | R::DX | R::DL | R::DH => 2,
        R::RBX | R::EBX | R::BX | R::BL | R::BH => 3,
        R::RSP | R::ESP | R::SP | R::SPL => 4,
        R::RBP | R::EBP | R::BP | R::BPL => 5,
        R::RSI | R::ESI | R::SI | R::SIL => 6,
        R::RDI | R::EDI | R::DI | R::DIL => 7,
        R::R8 | R::R8D | R::R8W | R::R8L => 8,
        R::R9 | R::R9D | R::R9W | R::R9L => 9,
        R::R10 | R::R10D | R::R10W | R::R10L => 10,
        R::R11 | R::R11D | R::R11W | R::R11L => 11,
        R::R12 | R::R12D | R::R12W | R::R12L => 12,
        R::R13 | R::R13D | R::R13W | R::R13L => 13,
        R::R14 | R::R14D | R::R14W | R::R14L => 14,
        R::R15 | R::R15D | R::R15W | R::R15L => 15,
        _ => return None,
    };
    Some(n)
}

/// Ширина имени регистра в байтах.
fn gp_size(reg: R) -> Option<u16> {
    let size = reg.size();
    match size {
        1 | 2 | 4 | 8 => Some(size as u16),
        _ => None,
    }
}

/// Обозначает ли имя старший байт младшего слова — `AH`, `CH`, `DH`, `BH`.
fn is_high_byte(reg: R) -> bool {
    matches!(reg, R::AH | R::CH | R::DH | R::BH)
}

/// Общий ли это регистр — любой ширины, включая байтовые формы.
///
/// Нужен там, где правило формулируется про общие регистры, а не про ширину
/// варнода. Эти две вещи легко спутать: `EIP` тоже даёт четырёхбайтовый
/// варнод, и правило «запись 32-битного имени обнуляет старшую половину» к
/// нему не относится.
pub fn is_general_purpose(reg: R) -> bool {
    gp_index(reg).is_some()
}
```

`crates/vect-lift/src/x86/mod.rs`:

```rust
//! Лифтер x86 — одно из двух мест в VectRE, знающих, что такая архитектура
//! существует.

pub mod regfile;
```

`crates/vect-lift/src/lib.rs`:

```rust
//! Подъём машинных инструкций в VIR-Low.
//!
//! Границей служит трейт [`Lifter`]: всё выше по стеку работает с варнодами и
//! не знает, какая архитектура их породила. Реализаций в A2 две —
//! 64- и 32-битный x86, — и они делят почти весь код, различаясь шириной
//! указателя и таблицей соглашений вызова.

#![forbid(unsafe_code)]

pub mod x86;

use vect_ir::FuncIr;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LiftError {
    /// Мнемоника, которую эта стадия не поднимает.
    ///
    /// Отказ, а не тихий пропуск: инструкция, выпавшая из VIR, превращается в
    /// анализ, уверенно рассуждающий о коде, которого он не видел.
    #[error("unsupported instruction: {0}")]
    Unsupported(String),
    /// Операнд, которому нет варнода — регистр, не моделируемый этой стадией.
    #[error("unsupported operand {index} of {mnemonic}")]
    UnsupportedOperand { mnemonic: String, index: u32 },
}

/// Перевод одной инструкции в операции VIR.
pub trait Lifter {
    /// Тип декодированной инструкции.
    type Insn;

    /// Поднять одну инструкцию, дописав операции в `out`.
    fn lift(&self, insn: &Self::Insn, out: &mut FuncIr) -> Result<(), LiftError>;

    /// Ширина указателя в байтах.
    fn pointer_size(&self) -> u16;
}
```

- [ ] **Step 5: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-lift --test regfile_test`
Expected: PASS — девять тестов.

Если `R::None` не существует под этим именем в `iced-x86 1.21`, посмотреть перечисление в `src/enums.rs` вендоренного крейта и взять точное имя; сказать об этом в отчёте.

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-lift Cargo.toml
git commit -m "A register file where AH is an offset, not a special case"
```

---

## Task 6: Оракул — харнесс

**Files:**
- Create: `crates/vect-lift/tests/oracle/mod.rs`
- Create: `crates/vect-lift/tests/oracle_mode64.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs`

**Interfaces:**
- Consumes: `Machine` (задача 3), `regfile` (задача 5), `remu64::{Engine, EngineMode, Register, Permission}`.
- Produces: `oracle::{Oracle, Divergence}`; `Oracle::{new, check}`. Используется задачами 7–12.
- Produces: `vect_lift::x86::X86Lifter` с `X86Lifter::new(bits)`.

**Почему шестой, а не последней.** Всё, что лифтится после этой задачи, проверяется сразу. Оракул, построенный в конце, проверяет восемь задач разом и не говорит, которая из них сломана.

**Что именно доказывается.** remu64 прошёл дифференциальную проверку против настоящего исполнения на хосте. Значит это не «две мои реализации согласны друг с другом», а «моя согласна с железом через посредника, который согласен с железом».

- [ ] **Step 1: Написать падающий тест**

`crates/vect-lift/tests/oracle_mode64.rs`:

```rust
mod oracle;

use iced_x86::code_asm::*;
use oracle::{Oracle, OracleError};

#[test]
fn the_harness_agrees_with_the_emulator_on_a_register_move() {
    // Первая инструкция, которую умеет лифтер: она здесь не ради покрытия, а
    // чтобы доказать, что харнесс работает.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rbx, rax)).expect("mov rbx, rax");
}

#[test]
fn the_harness_can_actually_fail() {
    // Ворота, неспособные упасть, — не ворота. Здесь сравнение намеренно
    // кормят состоянием, которого лифтер не производил, и оракул обязан это
    // заметить.
    let mut o = Oracle::new(64);
    let divergence = o.check_against_wrong_lift(|a| a.mov(rbx, rax));

    // Не `is_err()`: под него подошла бы и неудача сборки, и отказ подъёма —
    // то есть ровно те исходы, которые означают, что сравнение до дела не
    // дошло. Проверять надо, что сработало именно сравнение.
    assert!(
        matches!(&divergence, Err(OracleError::Diverged(_))),
        "ожидалось расхождение сравнения, получено {divergence:?}"
    );
}

#[test]
fn an_instruction_the_lifter_refuses_is_reported_as_such() {
    // Отказ лифтера — не расхождение семантики, и оракул обязан различать
    // «мы не умеем» и «мы неправы».
    let mut o = Oracle::new(64);
    let err = o.check(|a| a.cpuid());
    assert!(format!("{err:?}").contains("Unsupported"), "got {err:?}");
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: FAIL — модуля `oracle` нет.

- [ ] **Step 3: Реализовать диспетчер лифтера**

Заменить `crates/vect-lift/src/x86/mod.rs` целиком:

```rust
//! Лифтер x86 — одно из двух мест в VectRE, знающих, что такая архитектура
//! существует.

pub mod regfile;

use iced_x86::{Instruction, Mnemonic};
use vect_ir::FuncIr;

use crate::{LiftError, Lifter};

/// Подъём x86 в VIR-Low.
///
/// Одна структура на оба режима: 64- и 32-битный различаются шириной
/// указателя и ничем больше в том, что поднимает эта стадия. Регистровый файл
/// у них общий — `ESP` это то же смещение, что `RSP`, только окно уже.
pub struct X86Lifter {
    bits: u32,
}

impl X86Lifter {
    /// `bits` — 32 или 64.
    pub fn new(bits: u32) -> Self {
        Self { bits }
    }
}

impl Lifter for X86Lifter {
    type Insn = Instruction;

    fn lift(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
        match insn.mnemonic() {
            Mnemonic::Mov => self.lift_mov(insn, out),
            m => Err(LiftError::Unsupported(format!("{m:?}"))),
        }
    }

    fn pointer_size(&self) -> u16 {
        (self.bits / 8) as u16
    }
}

impl X86Lifter {
    /// `mov reg, reg` — единственная форма, которую поднимает эта задача.
    ///
    /// Остальные формы и остальные мнемоники приезжают задачами 7–11; здесь
    /// достаточно одной, чтобы оракул было чем проверить.
    fn lift_mov(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
        use iced_x86::OpKind;
        use vect_ir::{Op, OpCode};

        if insn.op_count() != 2
            || insn.op_kind(0) != OpKind::Register
            || insn.op_kind(1) != OpKind::Register
        {
            return Err(LiftError::Unsupported(format!(
                "{:?} with operand kinds this task does not lift",
                insn.mnemonic()
            )));
        }

        let dst = regfile::varnode_of(insn.op_register(0)).ok_or_else(|| {
            LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index: 0 }
        })?;
        let src = regfile::varnode_of(insn.op_register(1)).ok_or_else(|| {
            LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index: 1 }
        })?;

        // Запись 32-битного имени обнуляет старшие 32 бита — правило x86-64,
        // которое здесь не особый случай, а следствие: пишем в узкое окно и
        // отдельно зануляем остаток.
        if self.bits == 64 && dst.size == 4 {
            let full = vect_ir::Varnode::reg(dst.offset, 8);
            out.push(insn.ip(), Op::with_output(OpCode::IntZExt, full, &[src]));
        } else {
            out.push(insn.ip(), Op::with_output(OpCode::Copy, dst, &[src]));
        }
        Ok(())
    }
}
```

- [ ] **Step 4: Реализовать харнесс оракула**

`crates/vect-lift/tests/oracle/mod.rs`:

```rust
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
        write!(
            f,
            "{}: эмулятор {:#x}, лифтер {:#x}",
            self.what, self.emulated, self.lifted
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

pub struct Oracle {
    bits: u32,
}

impl Oracle {
    pub fn new(bits: u32) -> Self {
        Self { bits }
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
        engine
            .memory
            .write(CODE, &code)
            .map_err(|e| OracleError::Emulate(e.to_string()))?;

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
                return Err(OracleError::Lift(LiftError::Unsupported(
                    "undecodable bytes".into(),
                )));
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
        for (offset, remu, name) in GP {
            let emulated = engine.reg_read(*remu);
            let lifted = machine
                .read(&Varnode::reg(*offset, 8))
                .map_err(|e| OracleError::Interpret(e.to_string()))?;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: (*name).into(),
                    emulated,
                    lifted,
                }));
            }
        }

        Ok(())
    }
}
```

- [ ] **Step 5: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: PASS — три теста.

Тест `the_harness_can_actually_fail` обязан проходить **за счёт того, что оракул вернул ошибку**. Если он проходит, потому что ошибку вернуло что-то другое — например, подъём отказал, — это не доказательство: разобраться и сказать в отчёте.

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-lift
git commit -m "The oracle arrives sixth so everything after it is policed on arrival"
```

---

## Task 7: Операнды

**Files:**
- Create: `crates/vect-lift/src/x86/operand.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs`
- Test: `crates/vect-lift/tests/oracle_mode64.rs` (дописать)

**Interfaces:**
- Consumes: `regfile` (задача 5), `X86Lifter` (задача 6).
- Produces: `x86::operand::{Emitter, read_operand, write_operand, effective_address}`. Используется задачами 8–11.

**Что здесь трудного.** Операнд памяти в x86 — это `база + индекс * масштаб + смещение`, любая часть которого может отсутствовать, а в 64-битном режиме база может быть `RIP`. Адрес вычисляется в VIR, а не в лифтере: константу лифтер знает, а содержимое регистра — нет.

- [ ] **Step 1: Дописать падающий тест**

Добавить в `crates/vect-lift/tests/oracle_mode64.rs`:

```rust
#[test]
fn a_move_from_memory_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rax, qword_ptr(rsp))).expect("mov rax, [rsp]");
}

#[test]
fn a_move_to_memory_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(qword_ptr(rsp + 8), rcx)).expect("mov [rsp+8], rcx");
}

#[test]
fn a_scaled_index_agrees() {
    // база + индекс * масштаб + смещение — весь адресный режим сразу.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rdx, 2i64)?;
        a.mov(rax, qword_ptr(rsp + rdx * 8 + 16))
    })
    .expect("mov rax, [rsp+rdx*8+16]");
}

#[test]
fn an_immediate_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rax, 0x1234_5678i64)).expect("mov rax, imm");
}

#[test]
fn writing_a_32_bit_name_zeroes_the_upper_half() {
    // Правило x86-64, которое у нас не особый случай: пишем в узкое окно и
    // зануляем остаток, потому что варнод это окно и есть.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(eax, ecx)).expect("mov eax, ecx");
}

#[test]
fn writing_a_16_bit_name_leaves_the_upper_half_alone() {
    // И это не симметрично предыдущему: обнуление старшей половины — правило
    // только для 32-битных имён.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(ax, cx)).expect("mov ax, cx");
}

#[test]
fn writing_ah_leaves_al_alone() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(ah, cl)).expect("mov ah, cl");
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: FAIL — лифтер отказывает на формах с памятью и непосредственным операндом.

- [ ] **Step 3: Реализовать**

`crates/vect-lift/src/x86/operand.rs`:

```rust
use iced_x86::{Instruction, OpKind};
use vect_ir::{FuncIr, Op, OpCode, Varnode};

use super::regfile;
use crate::LiftError;

/// Выдача операций с раздачей временных варнодов.
///
/// Существует потому, что почти каждая инструкция заводит промежуточные
/// величины, и раздавать им смещения вручную — верный способ переиспользовать
/// одно дважды.
pub struct Emitter<'a> {
    pub ir: &'a mut FuncIr,
    pub addr: u64,
    next_temp: u64,
}

impl<'a> Emitter<'a> {
    pub fn new(ir: &'a mut FuncIr, addr: u64) -> Self {
        Self { ir, addr, next_temp: 0 }
    }

    /// Свежий временный варнод указанного размера.
    pub fn temp(&mut self, size: u16) -> Varnode {
        let vn = Varnode::temp(self.next_temp, size);
        // Шаг в 16 байт, чтобы соседние временные никогда не перекрывались,
        // какой бы ширины ни были.
        self.next_temp += 16;
        vn
    }

    pub fn push(&mut self, op: Op) {
        self.ir.push(self.addr, op);
    }

    /// `out = op(a, b)`.
    pub fn binary(&mut self, code: OpCode, out: Varnode, a: Varnode, b: Varnode) {
        self.push(Op::with_output(code, out, &[a, b]));
    }

    /// `out = op(a)`.
    pub fn unary(&mut self, code: OpCode, out: Varnode, a: Varnode) {
        self.push(Op::with_output(code, out, &[a]));
    }
}

/// Размер операнда в байтах.
fn op_size(insn: &Instruction, i: u32) -> Option<u16> {
    match insn.op_kind(i) {
        OpKind::Register => regfile::varnode_of(insn.op_register(i)).map(|v| v.size),
        OpKind::Memory => match insn.memory_size().size() {
            0 => None,
            n => u16::try_from(n).ok(),
        },
        _ => None,
    }
}

/// Вычислить эффективный адрес операнда памяти в свежий временный варнод.
///
/// Адрес считается в VIR, а не в лифтере: смещение и масштаб лифтер знает,
/// а содержимое базы и индекса — нет.
pub fn effective_address(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    ptr_size: u16,
) -> Result<Varnode, LiftError> {
    let mnemonic = format!("{:?}", insn.mnemonic());
    let addr = e.temp(ptr_size);

    let base = insn.memory_base();
    let index = insn.memory_index();
    let disp = insn.memory_displacement64();

    // RIP-относительная адресация: iced уже сложила смещение с адресом
    // следующей инструкции, так что здесь это просто константа.
    if base == iced_x86::Register::RIP || base == iced_x86::Register::EIP {
        e.unary(OpCode::Copy, addr, Varnode::constant(disp, ptr_size));
        return Ok(addr);
    }

    // Префикс переопределения размера адреса (`0x67`) заставляет декодер
    // отдавать базу и индекс 32-битными именами, а считать адрес всё равно
    // пришлось бы в указательной ширине. Смешивать варноды разной ширины в
    // одном сложении — значит посчитать неверный адрес молча, поэтому такая
    // форма отвергается. Поддержка адресации с переопределением — работа A2b;
    // до тех пор лучше отказ, чем правдоподобный неверный адрес.
    for reg in [base, index] {
        if reg != iced_x86::Register::None {
            let width = regfile::varnode_of(reg).map_or(0, |v| v.size);
            if width != ptr_size {
                return Err(LiftError::Unsupported(format!(
                    "{mnemonic} with an address-size override"
                )));
            }
        }
    }

    let mut have_term = false;

    if base != iced_x86::Register::None {
        let b = regfile::varnode_of(base)
            .ok_or_else(|| LiftError::UnsupportedOperand { mnemonic: mnemonic.clone(), index: 0 })?;
        e.unary(OpCode::Copy, addr, b);
        have_term = true;
    }

    if index != iced_x86::Register::None {
        let idx = regfile::varnode_of(index)
            .ok_or_else(|| LiftError::UnsupportedOperand { mnemonic: mnemonic.clone(), index: 0 })?;
        let scaled = e.temp(ptr_size);
        e.binary(
            OpCode::IntMult,
            scaled,
            idx,
            Varnode::constant(u64::from(insn.memory_index_scale()), ptr_size),
        );
        if have_term {
            e.binary(OpCode::IntAdd, addr, addr, scaled);
        } else {
            e.unary(OpCode::Copy, addr, scaled);
            have_term = true;
        }
    }

    if disp != 0 || !have_term {
        let d = Varnode::constant(disp, ptr_size);
        if have_term {
            e.binary(OpCode::IntAdd, addr, addr, d);
        } else {
            e.unary(OpCode::Copy, addr, d);
        }
    }

    Ok(addr)
}

/// Прочитать операнд `i` в варнод, из которого можно считать.
///
/// Для регистра и константы это сам операнд; для памяти — свежий временный,
/// в который выдана операция `LOAD`.
pub fn read_operand(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    ptr_size: u16,
) -> Result<Varnode, LiftError> {
    let mnemonic = format!("{:?}", insn.mnemonic());
    match insn.op_kind(i) {
        OpKind::Register => regfile::varnode_of(insn.op_register(i))
            .ok_or(LiftError::UnsupportedOperand { mnemonic, index: i }),
        OpKind::Memory => {
            let size = op_size(insn, i)
                .ok_or(LiftError::UnsupportedOperand { mnemonic: mnemonic.clone(), index: i })?;
            let addr = effective_address(e, insn, ptr_size)?;
            let out = e.temp(size);
            e.unary(OpCode::Load, out, addr);
            Ok(out)
        }
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => {
            // `immediate(i)` возвращает значение уже с учётом знакового
            // расширения, которое кодировка подразумевает.
            let size = other_operand_size(insn, i, ptr_size);
            Ok(Varnode::constant(insn.immediate(i), size))
        }
        _ => Err(LiftError::UnsupportedOperand { mnemonic, index: i }),
    }
}

/// Ширина, в которой надо читать непосредственный операнд: та же, что у
/// операнда, с которым он считается.
fn other_operand_size(insn: &Instruction, i: u32, ptr_size: u16) -> u16 {
    let other = if i == 0 { 1 } else { 0 };
    // У одноместной инструкции с непосредственным операндом второго операнда
    // нет, и спрашивать его вид — это `debug_assert` внутри декодера. Ширина
    // указателя тут верный ответ по умолчанию.
    if other >= insn.op_count() {
        return ptr_size;
    }
    op_size(insn, other).unwrap_or(ptr_size)
}

/// Записать `value` в операнд `i`.
///
/// Для 32-битного регистрового приёмника в 64-битном режиме запись расширяется
/// нулями до полной восьмёрки — правило x86-64, выраженное как расширение, а
/// не как особый случай.
pub fn write_operand(
    e: &mut Emitter<'_>,
    insn: &Instruction,
    i: u32,
    value: Varnode,
    ptr_size: u16,
    bits: u32,
) -> Result<(), LiftError> {
    let mnemonic = format!("{:?}", insn.mnemonic());
    match insn.op_kind(i) {
        OpKind::Register => {
            let reg = insn.op_register(i);
            let dst = regfile::varnode_of(reg)
                .ok_or(LiftError::UnsupportedOperand { mnemonic, index: i })?;
            // Про общий регистр, а не про ширину: `EIP` тоже четырёхбайтовый,
            // и обнулять «старшую половину» ему нечего.
            if bits == 64 && dst.size == 4 && regfile::is_general_purpose(reg) {
                let full = Varnode::reg(dst.offset, 8);
                e.unary(OpCode::IntZExt, full, value);
            } else {
                e.unary(OpCode::Copy, dst, value);
            }
            Ok(())
        }
        OpKind::Memory => {
            let addr = effective_address(e, insn, ptr_size)?;
            e.push(Op::new(OpCode::Store, &[addr, value]));
            Ok(())
        }
        _ => Err(LiftError::UnsupportedOperand { mnemonic, index: i }),
    }
}
```

- [ ] **Step 4: Подключить операнды к `mov`**

Заменить `lift_mov` в `crates/vect-lift/src/x86/mod.rs`:

```rust
    fn lift_mov(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
        let mut e = operand::Emitter::new(out, insn.ip());
        let src = operand::read_operand(&mut e, insn, 1, self.pointer_size())?;
        operand::write_operand(&mut e, insn, 0, src, self.pointer_size(), self.bits)
    }
```

и добавить `mod operand;` рядом с `pub mod regfile;`, а также `use operand::Emitter;` там, где он понадобится задачам 8–11.

- [ ] **Step 5: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: PASS — десять тестов.

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-lift
git commit -m "Operands: the address is computed in the IR because only the IR knows the register"
```

---

## Task 8: Арифметика и логика с явными флагами

**Files:**
- Create: `crates/vect-lift/src/x86/alu.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs`
- Modify: `crates/vect-lift/tests/oracle/mod.rs` (сравнивать флаги)
- Test: `crates/vect-lift/tests/oracle_mode64.rs` (дописать)

**Interfaces:**
- Consumes: `Emitter`, `read_operand`, `write_operand` (задача 7), `regfile::{CF, PF, AF, ZF, SF, OF}` (задача 5).
- Produces: `X86Lifter::lift_alu`. Используется задачей 12 (перепись покрытия).

**Здесь решается читаемость будущего вывода.** `cmp rax, rbx` даёт шесть присваиваний флагов, и это правильно: семантика честная. Схлопывать `SF != OF` обратно в `a < b` будет стадия A3 — но схлопывать можно только то, что сначала записано полностью.

- [ ] **Step 1: Расширить оракул на флаги**

В `crates/vect-lift/tests/oracle/mod.rs` добавить таблицу флагов и сравнение. После блока сравнения регистров, перед `Ok(())`:

```rust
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
            let lifted = machine
                .read(&vn)
                .map_err(|e| OracleError::Interpret(e.to_string()))?;
            if emulated != lifted {
                return Err(OracleError::Diverged(Divergence {
                    what: name.into(),
                    emulated,
                    lifted,
                }));
            }
        }
```

Сравнивать флаги только для инструкций, которые их задают, — соблазн, и ему поддаваться не надо: инструкция, которая флаг **не** трогает, обязана оставить его как был, и это ровно то, что проверяется. Начальные значения флагов оба исполнителя получают нулевыми.

- [ ] **Step 2: Написать падающий тест**

Добавить в `crates/vect-lift/tests/oracle_mode64.rs`:

```rust
#[test]
fn addition_sets_every_flag_the_processor_sets() {
    let mut o = Oracle::new(64);
    o.check(|a| a.add(rax, rcx)).expect("add rax, rcx");
}

#[test]
fn addition_that_carries_agrees_on_cf() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)
    })
    .expect("add с переносом");
}

#[test]
fn addition_that_overflows_signed_agrees_on_of() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, 0x7FFF_FFFF_FFFF_FFFFi64)?;
        a.add(rax, 1i32)
    })
    .expect("add со знаковым переполнением");
}

#[test]
fn subtraction_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.sub(rax, rcx)).expect("sub rax, rcx");
}

#[test]
fn comparison_writes_flags_and_nothing_else() {
    let mut o = Oracle::new(64);
    o.check(|a| a.cmp(rax, rcx)).expect("cmp rax, rcx");
}

#[test]
fn logical_operations_clear_carry_and_overflow() {
    let mut o = Oracle::new(64);
    o.check(|a| a.and(rax, rcx)).expect("and");
    let mut o = Oracle::new(64);
    o.check(|a| a.or(rax, rcx)).expect("or");
    let mut o = Oracle::new(64);
    o.check(|a| a.xor(rax, rcx)).expect("xor");
    let mut o = Oracle::new(64);
    o.check(|a| a.test(rax, rcx)).expect("test");
}

#[test]
fn increment_and_decrement_leave_carry_alone() {
    // inc и dec — единственные арифметические инструкции, не трогающие CF.
    //
    // Проверять это на значении, которое при ±1 не переносится, бессмысленно:
    // и «флаг оставлен как был», и «флаг пересчитан и вышел ноль» дают ноль,
    // и тест их не различает. Поэтому CF сперва выставляется в единицу
    // настоящим сложением, и только потом спрашивается, пережил ли он inc.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)?;
        a.inc(rcx)
    })
    .expect("inc сохраняет CF");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)?;
        a.dec(rcx)
    })
    .expect("dec сохраняет CF");
}

#[test]
fn negation_and_complement_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.neg(rax)).expect("neg rax");

    // `not` не трогает ни одного флага — единственная логическая инструкция,
    // которая этого не делает. И доказывается это только на ненулевом
    // состоянии флагов, по той же причине, что у inc и dec выше.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)?;
        a.not(rcx)
    })
    .expect("not сохраняет флаги");
}

#[test]
fn byte_width_arithmetic_agrees() {
    // Узкая ширина — там, где перепутанная маска видна.
    let mut o = Oracle::new(64);
    o.check(|a| a.add(al, cl)).expect("add al, cl");
    let mut o = Oracle::new(64);
    o.check(|a| a.sub(ah, cl)).expect("sub ah, cl");
}

#[test]
fn arithmetic_with_a_memory_operand_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.add(rax, qword_ptr(rsp))).expect("add rax, [rsp]");
    let mut o = Oracle::new(64);
    o.check(|a| a.sub(qword_ptr(rsp), rcx)).expect("sub [rsp], rcx");
}
```

- [ ] **Step 3: Запустить и убедиться, что падает**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: FAIL — лифтер отказывает на `add`, и оракул сообщает `Unsupported`.

- [ ] **Step 4: Реализовать**

`crates/vect-lift/src/x86/alu.rs`:

```rust
use iced_x86::{Instruction, Mnemonic};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile::{AF, CF, OF, PF, SF, ZF};
use crate::LiftError;

/// Записать флаги, зависящие только от результата: ZF, SF и PF.
///
/// PF считается по младшему байту — так его определяет x86, и это не описка.
pub(super) fn alu_result_flags(e: &mut Emitter<'_>, result: Varnode) {
    e.binary(OpCode::IntEqual, ZF, result, Varnode::constant(0, result.size));
    e.binary(OpCode::IntSLess, SF, result, Varnode::constant(0, result.size));

    // Чётность младшего байта: сворачиваем восемь бит в один сдвигами и xor.
    let low = e.temp(1);
    e.binary(OpCode::SubPiece, low, result, Varnode::constant(0, 1));
    let t1 = e.temp(1);
    let s4 = e.temp(1);
    e.binary(OpCode::IntRight, s4, low, Varnode::constant(4, 1));
    e.binary(OpCode::IntXor, t1, low, s4);
    let t2 = e.temp(1);
    let s2 = e.temp(1);
    e.binary(OpCode::IntRight, s2, t1, Varnode::constant(2, 1));
    e.binary(OpCode::IntXor, t2, t1, s2);
    let t3 = e.temp(1);
    let s1 = e.temp(1);
    e.binary(OpCode::IntRight, s1, t2, Varnode::constant(1, 1));
    e.binary(OpCode::IntXor, t3, t2, s1);
    let bit = e.temp(1);
    e.binary(OpCode::IntAnd, bit, t3, Varnode::constant(1, 1));
    // PF установлен при ЧЁТНОМ числе единиц, то есть когда свёртка равна нулю.
    e.binary(OpCode::IntEqual, PF, bit, Varnode::constant(0, 1));
}

/// Вспомогательный перенос: перенос из бита 3 в бит 4.
///
/// Считается по младшим полубайтам обоих операндов — то самое определение,
/// из-за которого AF нельзя вывести из результата.
fn aux_flag(e: &mut Emitter<'_>, a: Varnode, b: Varnode, sub: bool) {
    let la = e.temp(1);
    let lb = e.temp(1);
    let byte_a = e.temp(1);
    let byte_b = e.temp(1);
    e.binary(OpCode::SubPiece, byte_a, a, Varnode::constant(0, 1));
    e.binary(OpCode::SubPiece, byte_b, b, Varnode::constant(0, 1));
    e.binary(OpCode::IntAnd, la, byte_a, Varnode::constant(0x0F, 1));
    e.binary(OpCode::IntAnd, lb, byte_b, Varnode::constant(0x0F, 1));
    if sub {
        e.binary(OpCode::IntLess, AF, la, lb);
    } else {
        let sum = e.temp(1);
        e.binary(OpCode::IntAdd, sum, la, lb);
        e.binary(OpCode::IntLess, AF, Varnode::constant(0x0F, 1), sum);
    }
}

impl super::X86Lifter {
    pub(super) fn lift_alu(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        // Одноместные: neg и not.
        if matches!(m, Mnemonic::Neg | Mnemonic::Not) {
            let a = read_operand(&mut e, insn, 0, ptr)?;
            let result = e.temp(a.size);
            match m {
                Mnemonic::Neg => {
                    e.unary(OpCode::IntNegate, result, a);
                    // CF установлен, если операнд был ненулевым.
                    e.binary(OpCode::IntNotEqual, CF, a, Varnode::constant(0, a.size));
                    e.binary(OpCode::IntSBorrow, OF, Varnode::constant(0, a.size), a);
                    aux_flag(&mut e, Varnode::constant(0, a.size), a, true);
                    alu_result_flags(&mut e, result);
                }
                // `not` не трогает ни одного флага — единственная логическая
                // инструкция, которая этого не делает.
                _ => e.unary(OpCode::IntNot, result, a),
            }
            return write_operand(&mut e, insn, 0, result, ptr, self.bits_inner());
        }

        // inc и dec: как add/sub на единицу, но CF не трогают.
        if matches!(m, Mnemonic::Inc | Mnemonic::Dec) {
            let a = read_operand(&mut e, insn, 0, ptr)?;
            let one = Varnode::constant(1, a.size);
            let result = e.temp(a.size);
            if m == Mnemonic::Inc {
                e.binary(OpCode::IntAdd, result, a, one);
                e.binary(OpCode::IntSCarry, OF, a, one);
                aux_flag(&mut e, a, one, false);
            } else {
                e.binary(OpCode::IntSub, result, a, one);
                e.binary(OpCode::IntSBorrow, OF, a, one);
                aux_flag(&mut e, a, one, true);
            }
            alu_result_flags(&mut e, result);
            return write_operand(&mut e, insn, 0, result, ptr, self.bits_inner());
        }

        // Двухместные.
        let a = read_operand(&mut e, insn, 0, ptr)?;
        let b_raw = read_operand(&mut e, insn, 1, ptr)?;
        // Непосредственный операнд приходит в ширине кодировки; приводим к
        // ширине приёмника, потому что вся арифметика идёт в ней.
        // Непосредственный операнд приходит из `read_operand` уже приведённым
        // к ширине приёмника, так что ширины обязаны совпасть. Молча расширять
        // здесь — значит завести ветку, которая никогда не исполняется и
        // потому никогда не проверяется; а если она вдруг исполнится, это
        // означает, что изменился конвейер операндов, и узнать об этом надо
        // громко.
        if b_raw.size != a.size {
            return Err(LiftError::Unsupported(format!(
                "{m:?}: ширины операндов {} и {} разошлись",
                a.size, b_raw.size
            )));
        }
        let b = b_raw;
        let result = e.temp(a.size);

        match m {
            Mnemonic::Add => {
                e.binary(OpCode::IntAdd, result, a, b);
                e.binary(OpCode::IntCarry, CF, a, b);
                e.binary(OpCode::IntSCarry, OF, a, b);
                aux_flag(&mut e, a, b, false);
            }
            Mnemonic::Sub | Mnemonic::Cmp => {
                e.binary(OpCode::IntSub, result, a, b);
                e.binary(OpCode::IntLess, CF, a, b);
                e.binary(OpCode::IntSBorrow, OF, a, b);
                aux_flag(&mut e, a, b, true);
            }
            Mnemonic::And | Mnemonic::Test => {
                e.binary(OpCode::IntAnd, result, a, b);
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
                // AF после логической операции не определён архитектурно.
                // Обнуляем, потому что так делает эта машина, и оракул это
                // проверит; если разойдёмся — разойдёмся громко.
                e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));
            }
            Mnemonic::Or => {
                e.binary(OpCode::IntOr, result, a, b);
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));
            }
            Mnemonic::Xor => {
                e.binary(OpCode::IntXor, result, a, b);
                e.unary(OpCode::Copy, CF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, OF, Varnode::constant(0, 1));
                e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));
            }
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        }

        alu_result_flags(&mut e, result);

        // cmp и test считают результат и выбрасывают его: они существуют ради
        // флагов.
        if matches!(m, Mnemonic::Cmp | Mnemonic::Test) {
            return Ok(());
        }
        write_operand(&mut e, insn, 0, result, ptr, self.bits_inner())
    }
}
```

Добавить в `crates/vect-lift/src/x86/mod.rs` внутренние геттеры (лифтинг живёт в модулях-соседях, а поля приватны) и ветви диспетчера:

```rust
impl X86Lifter {
    pub(super) fn bits_inner(&self) -> u32 {
        self.bits
    }

    pub(super) fn pointer_size_inner(&self) -> u16 {
        (self.bits / 8) as u16
    }
}
```

и в `lift`:

```rust
            Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Cmp
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Test
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Not => self.lift_alu(insn, out),
```

плюс `mod alu;`.

- [ ] **Step 5: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: PASS — двадцать тестов.

**Расхождение здесь — находка, а не помеха.** Оракул назовёт флаг и оба значения. Чинить в `alu.rs`, сверяясь с определением флага, а не подгонять ожидание. Наиболее вероятные места: AF (считается по полубайтам, а не по результату), PF (по младшему байту, и установлен при чётном числе единиц), OF после `sub` (это `IntSBorrow`, а не `IntSCarry`).

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-lift
git commit -m "Flags as explicit assignments, because A3 can only fold what A2 wrote down"
```

---

## Task 9: Сдвиги

**Files:**
- Create: `crates/vect-lift/src/x86/shift.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs`
- Test: `crates/vect-lift/tests/oracle_mode64.rs` (дописать)

**Interfaces:**
- Consumes: `Emitter`, операнды (задача 7), флаги (задача 5).
- Produces: `X86Lifter::lift_shift`.

**Что здесь неочевидно.** Счётчик сдвига маскируется — пятью битами при 32 битах и ниже, шестью при 64. Сдвиг на ноль не трогает ни одного флага вообще, и это не мелочь: это отдельная ветка.

- [ ] **Step 1: Написать падающий тест**

Добавить в `crates/vect-lift/tests/oracle_mode64.rs`:

```rust
#[test]
fn shifts_by_an_immediate_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.shl(rax, 4u32)).expect("shl rax, 4");
    let mut o = Oracle::new(64);
    o.check(|a| a.shr(rax, 4u32)).expect("shr rax, 4");
    let mut o = Oracle::new(64);
    o.check(|a| a.sar(rax, 4u32)).expect("sar rax, 4");
}

#[test]
fn an_arithmetic_shift_of_a_negative_value_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -8i64)?;
        a.sar(rax, 2u32)
    })
    .expect("sar отрицательного");
}

#[test]
fn a_shift_count_is_masked_by_the_operand_width() {
    // 64 маскируется в 0 при 64-битном операнде — то есть сдвига не будет, и
    // флаги остаются нетронутыми.
    let mut o = Oracle::new(64);
    o.check(|a| a.shl(rax, 64u32)).expect("shl rax, 64");
    // А при 32-битном операнде маска пятибитная: 33 это сдвиг на 1.
    let mut o = Oracle::new(64);
    o.check(|a| a.shl(eax, 33u32)).expect("shl eax, 33");
}

#[test]
fn a_shift_by_one_sets_overflow_the_way_the_processor_does() {
    // Единственный счётчик, при котором OF определён, и определён по-разному
    // для трёх инструкций. Первый случай — тот, который прошлая редакция
    // проваливала бы: старшие два бита различаются, и OF обязан стать
    // единицей.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, 0x4000_0000_0000_0000i64)?;
        a.shl(rax, 1u32)
    })
    .expect("shl на единицу, старшие биты различны");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.shl(rax, 1u32)
    })
    .expect("shl на единицу, старшие биты одинаковы");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.shr(rax, 1u32)
    })
    .expect("shr на единицу со старшим битом");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.sar(rax, 1u32)
    })
    .expect("sar на единицу");
}

#[test]
fn a_shift_by_cl_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rcx, 3i64)?;
        a.shl(rax, cl)
    })
    .expect("shl rax, cl");
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: FAIL — `Unsupported("Shl")`.

- [ ] **Step 3: Реализовать**

`crates/vect-lift/src/x86/shift.rs`:

```rust
use iced_x86::{Instruction, Mnemonic};
use vect_ir::{OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile::{AF, CF, OF, PF, SF, ZF};
use crate::LiftError;

/// Смешать два кандидата в `flag` по предикатам, которые в сумме дают
/// единицу: `flag = a_val * a_pred + b_val * b_pred`.
///
/// IR не умеет ветвиться внутри инструкции, поэтому выбор между «новым» и
/// «старым» значением флага — умножение на предикат, а не `if`. Один и тот же
/// варнод может быть входом и выходом: обе операции `IntMult` читают его
/// раньше, чем финальный `IntOr` в него запишет.
fn mux_flag(
    e: &mut Emitter<'_>,
    flag: Varnode,
    a_val: Varnode,
    a_pred: Varnode,
    b_val: Varnode,
    b_pred: Varnode,
) {
    let ta = e.temp(1);
    let tb = e.temp(1);
    e.binary(OpCode::IntMult, ta, a_val, a_pred);
    e.binary(OpCode::IntMult, tb, b_val, b_pred);
    e.binary(OpCode::IntOr, flag, ta, tb);
}

/// Старший бит значения как однобайтовый предикат.
fn msb_of(e: &mut Emitter<'_>, v: Varnode) -> Varnode {
    let shifted = e.temp(v.size);
    e.binary(
        OpCode::IntRight,
        shifted,
        v,
        Varnode::constant(u64::from(v.size) * 8 - 1, v.size),
    );
    let low = e.temp(1);
    e.binary(OpCode::SubPiece, low, shifted, Varnode::constant(0, 1));
    let bit = e.temp(1);
    e.binary(OpCode::IntAnd, bit, low, Varnode::constant(1, 1));
    bit
}

impl super::X86Lifter {
    pub(super) fn lift_shift(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        let a = read_operand(&mut e, insn, 0, ptr)?;
        let raw_count = read_operand(&mut e, insn, 1, ptr)?;

        // Счётчик маскируется шириной операнда: шесть бит для восьмибайтового,
        // пять для всех остальных.
        let mask = if a.size == 8 { 0x3F } else { 0x1F };
        let count = e.temp(a.size);
        let narrowed = e.temp(a.size);
        if raw_count.size == a.size {
            e.unary(OpCode::Copy, narrowed, raw_count);
        } else {
            e.unary(OpCode::IntZExt, narrowed, raw_count);
        }
        e.binary(OpCode::IntAnd, count, narrowed, Varnode::constant(mask, a.size));

        let result = e.temp(a.size);
        let code = match m {
            Mnemonic::Shl => OpCode::IntLeft,
            Mnemonic::Shr => OpCode::IntRight,
            Mnemonic::Sar => OpCode::IntSRight,
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        };
        e.binary(code, result, a, count);

        // Последний выдвинутый бит становится CF. Для влево это бит
        // `width - count`, для вправо — `count - 1`.
        let cf_bit = e.temp(a.size);
        match m {
            Mnemonic::Shl => {
                let width = Varnode::constant(u64::from(a.size) * 8, a.size);
                let from = e.temp(a.size);
                e.binary(OpCode::IntSub, from, width, count);
                e.binary(OpCode::IntRight, cf_bit, a, from);
            }
            _ => {
                let from = e.temp(a.size);
                e.binary(OpCode::IntSub, from, count, Varnode::constant(1, a.size));
                let shifted = e.temp(a.size);
                e.binary(
                    if m == Mnemonic::Sar { OpCode::IntSRight } else { OpCode::IntRight },
                    shifted,
                    a,
                    from,
                );
                e.unary(OpCode::Copy, cf_bit, shifted);
            }
        }
        let cf_value = e.temp(1);
        let low = e.temp(1);
        e.binary(OpCode::SubPiece, low, cf_bit, Varnode::constant(0, 1));
        e.binary(OpCode::IntAnd, cf_value, low, Varnode::constant(1, 1));

        // Сдвиг на ноль не трогает ни одного флага — архитектура формулирует
        // это без исключений («if the count is 0, the flags are not
        // affected»), не только для CF. Оракул подтвердил это на практике:
        // первая версия этого файла считала CF условно, а ZF/SF/PF безусловно
        // от результата, и `shl rax, 64` (счётчик маскируется в ноль) разошлась
        // по PF — лифтер пересчитал чётность результата, хотя маска обнулила
        // сдвиг и настоящий процессор флаг не тронул. Поэтому предикат общий,
        // и под ним — все шесть флагов, а не только перенос.
        let nonzero = e.temp(1);
        e.binary(OpCode::IntNotEqual, nonzero, count, Varnode::constant(0, a.size));
        let not_nonzero = e.temp(1);
        e.unary(OpCode::BoolNot, not_nonzero, nonzero);

        // CF: новое значение при ненулевом счётчике, иначе прежнее.
        mux_flag(&mut e, CF, cf_value, nonzero, CF, not_nonzero);

        // OF при сдвиге ровно на единицу архитектура определяет — и определяет
        // по-своему для каждой из трёх инструкций. Обнулять его и здесь, как
        // делала первая редакция, значит расходиться с процессором на всяком
        // `shl`/`shr` на единицу, где условие выполняется. Ревью нашло это,
        // посмотрев в эмулятор, а не в тесты: единственный тест со счётчиком
        // один проходил по совпадению — у его операнда оба старших бита
        // нулевые.
        //
        // При счётчике больше единицы архитектура OF не задаёт, и эта машина
        // его обнуляет; при нулевом флаг обязан остаться прежним, как и все
        // остальные. Отсюда выбор из трёх, а не из двух.
        let is_one = e.temp(1);
        e.binary(OpCode::IntEqual, is_one, count, Varnode::constant(1, a.size));
        let not_one = e.temp(1);
        e.unary(OpCode::BoolNot, not_one, is_one);

        let of_at_one = e.temp(1);
        match m {
            // Старший бит результата в XOR с перенесённым — то же самое, что
            // «старшие два бита исходного различаются».
            Mnemonic::Shl => {
                let msb_res = msb_of(&mut e, result);
                e.binary(OpCode::IntXor, of_at_one, msb_res, cf_value);
            }
            // Старший бит исходного значения.
            Mnemonic::Shr => {
                let msb_a = msb_of(&mut e, a);
                e.unary(OpCode::Copy, of_at_one, msb_a);
            }
            // У `sar` OF ноль при любом счётчике — это точное правило, а не
            // приближение.
            _ => e.unary(OpCode::Copy, of_at_one, Varnode::constant(0, 1)),
        }

        let of_when_shifted = e.temp(1);
        mux_flag(
            &mut e,
            of_when_shifted,
            of_at_one,
            is_one,
            Varnode::constant(0, 1),
            not_one,
        );
        mux_flag(&mut e, OF, of_when_shifted, nonzero, OF, not_nonzero);

        // AF после сдвига не определён вовсе; эта машина его обнуляет.
        mux_flag(&mut e, AF, Varnode::constant(0, 1), nonzero, AF, not_nonzero);

        // ZF/SF/PF считает общий `alu_result_flags`, который пишет прямо в
        // регистры флагов, — поэтому старые значения снимаются заранее, а
        // после вызова записанные им «новые» смешиваются со снятыми по тому
        // же предикату.
        let old_zf = e.temp(1);
        let old_sf = e.temp(1);
        let old_pf = e.temp(1);
        e.unary(OpCode::Copy, old_zf, ZF);
        e.unary(OpCode::Copy, old_sf, SF);
        e.unary(OpCode::Copy, old_pf, PF);

        super::alu_result_flags(&mut e, result);

        mux_flag(&mut e, ZF, ZF, nonzero, old_zf, not_nonzero);
        mux_flag(&mut e, SF, SF, nonzero, old_sf, not_nonzero);
        mux_flag(&mut e, PF, PF, nonzero, old_pf, not_nonzero);

        write_operand(&mut e, insn, 0, result, ptr, bits)
    }
}
```

Задача 8 уже объявила `alu_result_flags` как `pub(super)`. Реэкспортировать её из
`mod.rs`, чтобы сосед звал через `super::` — **обычным `use`, не `pub(super) use`**:
реэкспорт с видимостью шире, чем у самого элемента, это ошибка E0364.

```rust
use alu::alu_result_flags;
```

Добавить в диспетчер `lift`:

```rust
            Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar => self.lift_shift(insn, out),
```

плюс `mod shift;`.

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: PASS — двадцать четыре теста.

Если расхождение по CF при нулевом счётчике — смотреть условную запись: она существует ровно ради этого случая. Если по OF — сказать в отчёте, какой счётчик и какое значение: возможно, стоит моделировать сдвиг на единицу отдельно.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-lift
git commit -m "Shifts, where a count of zero touches no flag and that is a branch, not a detail"
```

---

## Task 10: Стек и передача управления

**Files:**
- Create: `crates/vect-lift/src/x86/data.rs`
- Create: `crates/vect-lift/src/x86/control.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs`
- Test: `crates/vect-lift/tests/oracle_mode64.rs` (дописать)

**Interfaces:**
- Consumes: всё предыдущее.
- Produces: `X86Lifter::{lift_data, lift_control}`.

**Про сравнение управления.** Оракул сравнивает регистры и флаги; у `jmp`, `call` и `ret` наблюдаемый эффект — это RSP и то, что легло в память. Именно они и сравниваются; куда ушло управление, проверяет отдельный тест по `taken_branch`.

- [ ] **Step 1: Написать падающий тест**

Добавить в `crates/vect-lift/tests/oracle_mode64.rs`:

```rust
#[test]
fn lea_computes_an_address_without_touching_memory() {
    let mut o = Oracle::new(64);
    o.check(|a| a.lea(rax, qword_ptr(rsp + 0x20))).expect("lea");
}

#[test]
fn zero_and_sign_extending_moves_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.movzx(rax, cl)).expect("movzx rax, cl");
    let mut o = Oracle::new(64);
    o.check(|a| a.movsx(rax, cl)).expect("movsx rax, cl");
}

#[test]
fn push_and_pop_move_the_stack_pointer_the_right_way() {
    let mut o = Oracle::new(64);
    o.check(|a| a.push(rax)).expect("push rax");
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.push(rax)?;
        a.pop(rcx)
    })
    .expect("push/pop");
}

#[test]
fn a_call_pushes_the_return_address() {
    // Наблюдаемая часть — RSP и то, что легло на стек; куда ушло управление,
    // проверяет следующий тест.
    let mut o = Oracle::new(64);
    o.check(|a| {
        let mut target = a.create_label();
        a.call(target)?;
        a.set_label(&mut target)?;
        a.nop()
    })
    .expect("call");
}

#[test]
fn a_branch_target_is_what_the_lifter_says_it_is() {
    use vect_ir::FuncIr;
    use vect_lift::x86::X86Lifter;
    use vect_lift::Lifter;
    use vect_vir_interp::Machine;
    use iced_x86::{Decoder, DecoderOptions, Instruction};

    // jmp +2 — два байта вперёд от конца инструкции.
    let code = [0xEB, 0x02u8];
    let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);

    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).expect("jmp поднимается");

    let mut m = Machine::new(vect_lift::x86::regfile::REG_FILE_BYTES);
    for (_, op) in ir.ops() {
        m.step_op(op).expect("исполняется");
    }
    assert_eq!(m.taken_branch(), Some(0x1004));
}

#[test]
fn a_narrow_push_moves_the_stack_by_its_own_width() {
    // `push ax` двигает указатель на два, а не на восемь. Шаг, взятый из
    // ширины режима, здесь и вылезет: RSP — сравниваемый регистр, и
    // расхождение в шесть байт оракул увидит сразу.
    let mut o = Oracle::new(64);
    o.check(|a| a.push(ax)).expect("push ax");
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.push(ax)?;
        a.pop(cx)
    })
    .expect("push ax / pop cx");
}

#[test]
fn movsxd_widens_thirty_two_to_sixty_four() {
    // Та же ветка, что у movzx и movsx, но единственная форма, где источник
    // шире байта. Делит с ними код — и потому проходила бы незамеченной.
    let mut o = Oracle::new(64);
    o.check(|a| a.movsxd(rax, ecx)).expect("movsxd rax, ecx");
}

#[test]
fn a_call_goes_where_the_lifter_says_it_goes() {
    use iced_x86::{Decoder, DecoderOptions, Instruction};
    use vect_ir::FuncIr;
    use vect_lift::x86::{X86Lifter, regfile};
    use vect_lift::Lifter;
    use vect_vir_interp::Machine;

    // e8 rel32 — пять байт, цель считается от конца инструкции. Тест
    // существует, чтобы перепутанные `next_ip` и `near_branch_target`
    // (вызов, прыгающий сам в себя) были видны: адрес возврата и цель здесь
    // намеренно разные.
    let code = [0xE8, 0x05, 0x00, 0x00, 0x00u8];
    let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);

    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).expect("call поднимается");

    let mut m = Machine::new(regfile::REG_FILE_BYTES);
    m.map(0x2_0000, 0x1000);
    m.write(&vect_ir::Varnode::reg(32, 8), 0x2_0100).expect("rsp");
    for (_, op) in ir.ops() {
        m.step_op(op).expect("исполняется");
    }
    assert_eq!(m.taken_branch(), Some(0x100A), "цель, а не адрес возврата");
}

#[test]
fn ret_takes_the_return_address_and_the_callers_arguments_with_it() {
    use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};
    use vect_ir::{FuncIr, Varnode};
    use vect_lift::x86::{X86Lifter, regfile};
    use vect_lift::Lifter;
    use vect_vir_interp::Machine;

    // `ret` и `ret 8` — одна мнемоника и разный шаг стека; форма с
    // непосредственным операндом — обычное дело в stdcall и thiscall.
    // Оракул сюда не дотягивается: чтобы он исполнил возврат, адрес возврата
    // должен вести в отображённый код, и тест выродился бы в проверку
    // харнесса. Поэтому здесь проверяется наблюдаемое: куда ушло управление
    // и где остался указатель.
    const STACK: u64 = 0x2_0000;

    for (code, extra) in [(&[0xC3u8][..], 0u64), (&[0xC2, 0x08, 0x00][..], 8)] {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        assert_eq!(insn.mnemonic(), Mnemonic::Ret, "обе формы — один Ret");

        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).expect("ret поднимается");

        let mut m = Machine::new(regfile::REG_FILE_BYTES);
        m.map(STACK, 0x1000);
        m.write(&Varnode::reg(32, 8), STACK + 0x100).expect("rsp");
        m.write(&Varnode::ram(STACK + 0x100, 8), 0xDEAD_0000).expect("адрес возврата");
        for (_, op) in ir.ops() {
            m.step_op(op).expect("исполняется");
        }

        assert_eq!(m.taken_branch(), Some(0xDEAD_0000));
        assert_eq!(
            m.read(&Varnode::reg(32, 8)).expect("rsp"),
            STACK + 0x100 + 8 + extra,
            "ret с довеском {extra} обязан снять и адрес возврата, и аргументы"
        );
    }
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: FAIL — `Unsupported("Lea")`.

- [ ] **Step 3: Реализовать пересылку и стек**

`crates/vect-lift/src/x86/data.rs`:

```rust
use iced_x86::{Instruction, Mnemonic};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{Emitter, effective_address, read_operand, write_operand};
use super::regfile;
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_data(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        // RSP лежит по смещению 4 * 8 — в порядке кодирования x86.
        // Ширина — указательная: в 32-битном режиме это ESP, то же смещение.
        let sp = Varnode::reg(32, ptr);

        match insn.mnemonic() {
            Mnemonic::Mov => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                write_operand(&mut e, insn, 0, src, ptr, bits)
            }
            Mnemonic::Lea => {
                // Единственная инструкция, которой нужен адрес, а не то, что
                // по нему лежит.
                let addr = effective_address(&mut e, insn, ptr)?;
                write_operand(&mut e, insn, 0, addr, ptr, bits)
            }
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                let dst = regfile::varnode_of(insn.op_register(0)).ok_or(
                    LiftError::UnsupportedOperand {
                        mnemonic: format!("{:?}", insn.mnemonic()),
                        index: 0,
                    },
                )?;
                let widened = e.temp(dst.size);
                let code = if insn.mnemonic() == Mnemonic::Movzx {
                    OpCode::IntZExt
                } else {
                    OpCode::IntSExt
                };
                e.unary(code, widened, src);
                write_operand(&mut e, insn, 0, widened, ptr, bits)
            }
            Mnemonic::Push => {
                let step = stack_delta(insn)?;
                let width = slot_width(insn, step)?;
                let value = read_operand(&mut e, insn, 0, ptr)?;
                // Непосредственный операнд уже: `push 5` кладёт на стек целое
                // слово, знаково расширив единицу. Регистровые и памятные
                // формы сюда не попадают — там ширина совпадает с шагом.
                let value = if value.size == width {
                    value
                } else {
                    let widened = e.temp(width);
                    e.unary(OpCode::IntSExt, widened, value);
                    widened
                };
                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, value]));
                Ok(())
            }
            Mnemonic::Pop => {
                let step = stack_delta(insn)?;
                let width = slot_width(insn, step)?;
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                let value = e.temp(width);
                e.unary(OpCode::Load, value, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                write_operand(&mut e, insn, 0, value, ptr, bits)
            }
            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }
}

/// На сколько байт инструкция двигает указатель стека — со знаком.
///
/// Не ширина режима. `push ax` двигает его на два, `ret 8` — на восемь плюс
/// восемь. Зашитая указательная ширина верна для самых частых форм и молча
/// неверна для остальных, а расхождение в стеке оракул увидит, только если
/// тест соберёт именно эту форму. Число берётся у декодера — из той же
/// таблицы, из которой его берёт remu64, так что сравнение остаётся
/// сравнением с железом, а не спором двух догадок.
///
/// Ноль означает «этой инструкции нет в таблице». Для push/pop/call/ret это
/// невозможно; если случилось — отказ, а не движение на ноль.
pub(super) fn stack_delta(insn: &Instruction) -> Result<i64, LiftError> {
    let delta = i64::from(insn.stack_pointer_increment());
    if delta == 0 {
        return Err(LiftError::Unsupported(format!(
            "{:?}: у декодера нет шага стека",
            insn.mnemonic()
        )));
    }
    Ok(delta)
}

/// Ширина ячейки, которую push кладёт, а pop забирает.
///
/// Для них она равна модулю шага: у `push`/`pop` нет формы с довеском к
/// указателю, в отличие от `ret imm16`. Поэтому этот помощник существует
/// отдельно и к `ret` не применяется.
fn slot_width(insn: &Instruction, step: i64) -> Result<u16, LiftError> {
    u16::try_from(step.unsigned_abs()).map_err(|_| {
        LiftError::Unsupported(format!("{:?}: шаг стека не помещается в ширину", insn.mnemonic()))
    })
}
```

- [ ] **Step 4: Реализовать управление**

`crates/vect-lift/src/x86/control.rs`:

```rust
use iced_x86::{ConditionCode, Instruction, Mnemonic};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::Emitter;
use super::regfile::{CF, OF, PF, SF, ZF};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_control(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let sp = Varnode::reg(32, ptr);

        match insn.mnemonic() {
            Mnemonic::Jmp => {
                let target = Varnode::constant(insn.near_branch_target(), 8);
                e.push(Op::new(OpCode::Branch, &[target]));
                Ok(())
            }
            Mnemonic::Call => {
                // Адрес возврата ложится на стек перед передачей управления.
                // Шаг — у декодера: у ближнего вызова он совпадает с
                // указательной шириной, но пусть это будет следствием, а не
                // предположением.
                let step = super::data::stack_delta(insn)?;
                let ret = Varnode::constant(insn.next_ip(), ptr);
                let slot = e.temp(ptr);
                e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.unary(OpCode::Copy, slot, sp);
                e.push(Op::new(OpCode::Store, &[slot, ret]));
                e.push(Op::new(
                    OpCode::Call,
                    &[Varnode::constant(insn.near_branch_target(), 8)],
                ));
                Ok(())
            }
            Mnemonic::Ret => {
                // `ret 8` — это тот же `Mnemonic::Ret`: в iced нет отдельной
                // мнемоники для формы с непосредственным операндом, есть
                // только другой `Code`. Инструкция снимает адрес возврата и
                // сверх того сбрасывает аргументы вызывающего — обычное дело
                // в stdcall и thiscall, то есть в половине 32-битного
                // Windows-кода. Шаг у декодера уже содержит и то, и другое;
                // указательная ширина здесь была бы молчаливой недосдвижкой.
                let step = super::data::stack_delta(insn)?;
                let slot = e.temp(ptr);
                e.unary(OpCode::Copy, slot, sp);
                // Ширина адреса возврата — указательная, а не шаг: шаг у
                // `ret imm16` больше адреса.
                let target = e.temp(ptr);
                e.unary(OpCode::Load, target, slot);
                e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
                e.push(Op::new(OpCode::Return, &[target]));
                Ok(())
            }
            _ => {
                let cond = condition(&mut e, insn.condition_code())?;
                let target = Varnode::constant(insn.near_branch_target(), 8);
                e.push(Op::new(OpCode::CBranch, &[target, cond]));
                Ok(())
            }
        }
    }
}

/// Предикат условного перехода, собранный из флагов.
///
/// Именно эти выражения стадия A3 будет схлопывать обратно в `a < b`: чтобы
/// схлопнуть, надо сначала записать.
fn condition(e: &mut Emitter<'_>, cc: ConditionCode) -> Result<Varnode, LiftError> {
    let out = e.temp(1);
    match cc {
        ConditionCode::e => e.unary(OpCode::Copy, out, ZF),
        ConditionCode::ne => e.unary(OpCode::BoolNot, out, ZF),
        ConditionCode::b => e.unary(OpCode::Copy, out, CF),
        ConditionCode::ae => e.unary(OpCode::BoolNot, out, CF),
        ConditionCode::s => e.unary(OpCode::Copy, out, SF),
        ConditionCode::ns => e.unary(OpCode::BoolNot, out, SF),
        ConditionCode::o => e.unary(OpCode::Copy, out, OF),
        ConditionCode::no => e.unary(OpCode::BoolNot, out, OF),
        ConditionCode::p => e.unary(OpCode::Copy, out, PF),
        ConditionCode::np => e.unary(OpCode::BoolNot, out, PF),
        ConditionCode::be => e.binary(OpCode::BoolOr, out, CF, ZF),
        ConditionCode::a => {
            let t = e.temp(1);
            e.binary(OpCode::BoolOr, t, CF, ZF);
            e.unary(OpCode::BoolNot, out, t);
        }
        // Знаковое «меньше» — это SF != OF. То самое выражение, из-за которого
        // псевдокод без схлопывания нечитаем.
        ConditionCode::l => e.binary(OpCode::IntNotEqual, out, SF, OF),
        ConditionCode::ge => e.binary(OpCode::IntEqual, out, SF, OF),
        ConditionCode::le => {
            let ne = e.temp(1);
            e.binary(OpCode::IntNotEqual, ne, SF, OF);
            e.binary(OpCode::BoolOr, out, ne, ZF);
        }
        ConditionCode::g => {
            let ne = e.temp(1);
            e.binary(OpCode::IntNotEqual, ne, SF, OF);
            let le = e.temp(1);
            e.binary(OpCode::BoolOr, le, ne, ZF);
            e.unary(OpCode::BoolNot, out, le);
        }
        other => return Err(LiftError::Unsupported(format!("condition {other:?}"))),
    }
    Ok(out)
}
```

Добавить в диспетчер `lift`:

```rust
            Mnemonic::Mov
            | Mnemonic::Lea
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Push
            | Mnemonic::Pop => self.lift_data(insn, out),
            Mnemonic::Jmp | Mnemonic::Call | Mnemonic::Ret => self.lift_control(insn, out),
            // Условные переходы не перечисляются поимённо: их шестнадцать, и
            // `condition_code()` уже отличает их от всего остального.
            _ if insn.condition_code() != iced_x86::ConditionCode::None => {
                self.lift_control(insn, out)
            }
```

плюс `mod control;` и `mod data;`, и убрать прежний `lift_mov`.

- [ ] **Step 5: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: PASS — двадцать девять тестов.

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-lift
git commit -m "Stack and control flow, with the SF != OF that A3 will have to fold"
```

---

## Task 11: Условные переходы под оракулом

**Files:**
- Test: `crates/vect-lift/tests/oracle_mode64.rs` (дописать)

**Interfaces:**
- Consumes: всё предыдущее.
- Produces: ничего нового — задача доказывает связку «флаги → предикат».

**Почему отдельно.** Задача 10 сдала сборку предиката из флагов, но оракул сравнивает состояние **после** одной инструкции, а условный переход состояния не меняет. Проверять его надо иначе: задать флаги настоящей инструкцией, затем спросить у обоих исполнителей, взят переход или нет.

- [ ] **Step 1: Добавить в оракул проверку взятия перехода**

В `crates/vect-lift/tests/oracle/mod.rs` добавить метод:

```rust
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
        build: impl FnOnce(&mut CodeAssembler, &mut iced_x86::code_asm::CodeLabel) -> Result<(), IcedError>,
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
        engine.memory.map(CODE, PAGE, Permission::ALL).map_err(|e| OracleError::Emulate(e.to_string()))?;
        engine.memory.map(DATA, PAGE, Permission::ALL).map_err(|e| OracleError::Emulate(e.to_string()))?;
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

        if emulated_rip != lifted_rip {
            return Err(OracleError::Diverged(Divergence {
                what: "rip после условного перехода".into(),
                emulated: emulated_rip,
                lifted: lifted_rip,
            }));
        }
        Ok(emulated_rip != fallthrough)
    }
```

- [ ] **Step 2: Написать падающий тест**

Добавить в `crates/vect-lift/tests/oracle_mode64.rs`:

```rust
#[test]
fn signed_and_unsigned_conditions_agree_where_they_differ() {
    // Пара, на которой знаковое и беззнаковое сравнение расходятся: -1 меньше
    // единицы знаково и больше беззнаково. Условие, собранное не из тех
    // флагов, здесь и вылезет.
    let pairs: &[(u64, u64)] = &[
        (0, 0),
        (1, 0),
        (0, 1),
        (u64::MAX, 1),
        (1, u64::MAX),
        (0x7FFF_FFFF_FFFF_FFFF, u64::MAX),
    ];

    // Тип указан явно: без него массив разнородных замыканий не собрать.
    // Указатель на функцию `Copy`, поэтому `*build` в цикле законно.
    type Build = fn(&mut CodeAssembler, &mut CodeLabel) -> Result<(), IcedError>;
    let conditions: &[(&str, Build)] = &[
        ("jl", |a, t| a.jl(*t)),
        ("jb", |a, t| a.jb(*t)),
        ("jg", |a, t| a.jg(*t)),
        ("ja", |a, t| a.ja(*t)),
        ("je", |a, t| a.je(*t)),
        ("jle", |a, t| a.jle(*t)),
    ];

    for &(name, build) in conditions {
        let mut outcomes = Vec::new();
        for &(lhs, rhs) in pairs {
            let mut o = Oracle::new(64);
            let taken = o
                .check_branch(lhs, rhs, build)
                .unwrap_or_else(|e| panic!("{name} {lhs:#x},{rhs:#x}: {e:?}"));
            outcomes.push(taken);
        }

        // Ворота, неспособные упасть, — не ворота. Лифтер, который вовсе не
        // сообщает о переходе, отвечает «провалились» всегда и совпал бы с
        // эмулятором на каждой паре, где переход не берётся. Поэтому от
        // шести пар требуются обе развязки: тогда совпадение что-то значит.
        assert!(
            outcomes.iter().any(|&t| t) && outcomes.iter().any(|&t| !t),
            "{name}: все шесть пар дали одну развязку ({outcomes:?}) — \
             тест не отличает взятый переход от провала"
        );
    }
}
```

- [ ] **Step 3: Запустить и убедиться, что падает или проходит**

Run: `cargo test -p vect-lift --test oracle_mode64`

Если падает — оракул назовёт пару операндов и условие. Чинить в `control.rs::condition`, сверяясь с определением: `jl` это `SF != OF`, `jb` это `CF`, `jg` это `!(SF != OF) && !ZF`.

- [ ] **Step 4: Убедиться, что проходит**

Run: `cargo test -p vect-lift`
Expected: PASS. Точного числа тестов здесь нет намеренно — сверяйте не цифру,
а то, что упавших нет и что новый тест в списке присутствует.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-lift
git commit -m "Conditional branches: the one effect the state comparison cannot see"
```

---

## Task 12: 32-битный режим и перепись покрытия

**Files:**
- Modify: `crates/vect-lift/tests/oracle/mod.rs` (сравнение регистров по ширине режима)
- Create: `crates/vect-lift/tests/oracle_mode32.rs`
- Create: `crates/vect-lift/tests/coverage.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs` (док-комментарий о покрытии)

**Interfaces:**
- Consumes: всё предыдущее.
- Produces: доказательство, что обе ширины работают, и число, показывающее, сколько именно инструкций доказано.

**Почему 32 бита — не формальность.** Половина целевых образов 32-битные. Регистровый файл общий, но ширина указателя другая, стек ходит по четыре байта, а `movsxd` в этом режиме не существует. Если что-то сломано только здесь, оракул на 64 битах этого не увидит.

- [ ] **Step 0: Сравнивать ровно те биты, которые режим определяет**

В 32-битном режиме старшей половины регистра не существует. И у нас, и у
эмулятора она физически есть — оба держат восьмибайтовые слоты, — но что в
ней лежит после 32-битной записи, архитектура не говорит: у эмулятора это
деталь его реализации, у нас — наша. Сравнивать её значит требовать, чтобы
две реализации совпали в том, чего нет на процессоре; первое же расхождение
такого рода было бы не находкой, а шумом, и «починка» подогнала бы лифтер
под чужую внутреннюю кухню.

Поэтому сравнение маскируется шириной режима. В `crates/vect-lift/tests/oracle/mod.rs`
добавить в `impl Oracle`:

```rust
    /// Маска значащих битов регистра в текущем режиме.
    ///
    /// Флагов это не касается: они однобитные и определены в обоих режимах.
    fn reg_mask(&self) -> u64 {
        if self.bits == 64 { u64::MAX } else { 0xFFFF_FFFF }
    }
```

и применить её в сравнении регистров — обе стороны одинаково:

```rust
        let mask = self.reg_mask();
        for (offset, remu, name) in GP {
            let emulated = engine.reg_read(*remu) & mask;
            let lifted = machine
                .read(&Varnode::reg(*offset, 8))
                .map_err(|e| OracleError::Interpret(e.to_string()))?
                & mask;
            if emulated != lifted {
```

То же самое — в сравнении `RIP` внутри `check_branch`.

Run: `cargo test -p vect-lift`
Expected: PASS — маска на 64 битах равна `u64::MAX`, то есть для всех
существующих тестов это тождественная правка и ни один из них не должен
измениться.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-lift/tests/oracle_mode32.rs`:

```rust
mod oracle;

use iced_x86::code_asm::*;
use oracle::Oracle;

#[test]
fn moves_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(ebx, eax)).expect("mov ebx, eax");
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(eax, dword_ptr(esp))).expect("mov eax, [esp]");
}

#[test]
fn arithmetic_agrees_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.add(eax, ecx)).expect("add");
    let mut o = Oracle::new(32);
    o.check(|a| a.sub(eax, ecx)).expect("sub");
    let mut o = Oracle::new(32);
    o.check(|a| a.cmp(eax, ecx)).expect("cmp");
    let mut o = Oracle::new(32);
    o.check(|a| a.xor(eax, ecx)).expect("xor");
}

#[test]
fn the_stack_moves_by_four_not_eight() {
    // Тот же код лифтера, другая ширина указателя. Если бы размер стекового
    // шага был зашит константой, это упало бы здесь.
    let mut o = Oracle::new(32);
    o.check(|a| a.push(eax)).expect("push eax");
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.push(eax)?;
        a.pop(ecx)
    })
    .expect("push/pop");
}

#[test]
fn shifts_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.shl(eax, 4u32)).expect("shl");
    let mut o = Oracle::new(32);
    o.check(|a| a.sar(eax, 4u32)).expect("sar");
}

#[test]
fn there_is_no_upper_half_to_zero_in_32_bit_mode() {
    // Правило «запись 32-битного имени обнуляет старшие 32 бита» — свойство
    // 64-битного режима. Здесь обнулять нечего, и лифтер не должен пытаться.
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(eax, ecx)).expect("mov eax, ecx");
    let mut o = Oracle::new(32);
    o.check(|a| a.add(eax, 1i32)).expect("add eax, 1");
}
```

- [ ] **Step 2: Запустить и посмотреть результат**

Run: `cargo test -p vect-lift --test oracle_mode32`

Расхождение здесь — самое ценное, что даёт эта задача: оно означает, что что-то зашито под 64 бита. Наиболее вероятные места: шаг стека в `data.rs`/`control.rs`, обнуление старшей половины в `write_operand`, ширина `sp`.

- [ ] **Step 3: Починить найденное**

Править в `crates/vect-lift/src/x86/`. Каждую правку сопровождать словами, почему она верна для обеих ширин, а не только для той, что чинится.

- [ ] **Step 4: Написать перепись покрытия**

`crates/vect-lift/tests/coverage.rs`:

```rust
//! Сколько мнемоник лифтер поднимает — числом, а не на ощупь.
//!
//! Перепись существует, чтобы расширение покрытия в A2b было измеримым: без
//! неё «стало лучше» проверяется впечатлением.

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, Instruction};
use vect_ir::FuncIr;
use vect_lift::x86::X86Lifter;
use vect_lift::Lifter;

/// Инструкции, которые стадия A2 обязана поднимать.
fn covered(bits: u32) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &'static str, f: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        let mut a = CodeAssembler::new(bits).expect("assembler");
        f(&mut a).expect(name);
        out.push((name, a.assemble(0x1000).expect("encodes")));
    };

    if bits == 64 {
        add("mov", &|a| a.mov(rbx, rax));
        add("add", &|a| a.add(rax, rcx));
        add("sub", &|a| a.sub(rax, rcx));
        add("cmp", &|a| a.cmp(rax, rcx));
        add("and", &|a| a.and(rax, rcx));
        add("or", &|a| a.or(rax, rcx));
        add("xor", &|a| a.xor(rax, rcx));
        add("test", &|a| a.test(rax, rcx));
        add("inc", &|a| a.inc(rax));
        add("dec", &|a| a.dec(rax));
        add("neg", &|a| a.neg(rax));
        add("not", &|a| a.not(rax));
        add("shl", &|a| a.shl(rax, 1u32));
        add("shr", &|a| a.shr(rax, 1u32));
        add("sar", &|a| a.sar(rax, 1u32));
        add("lea", &|a| a.lea(rax, qword_ptr(rsp + 8)));
        add("movzx", &|a| a.movzx(rax, cl));
        add("movsx", &|a| a.movsx(rax, cl));
        add("push", &|a| a.push(rax));
        add("pop", &|a| a.pop(rax));
        add("ret", &|a| a.ret());
    } else {
        add("mov", &|a| a.mov(ebx, eax));
        add("add", &|a| a.add(eax, ecx));
        add("sub", &|a| a.sub(eax, ecx));
        add("cmp", &|a| a.cmp(eax, ecx));
        add("xor", &|a| a.xor(eax, ecx));
        add("shl", &|a| a.shl(eax, 1u32));
        add("lea", &|a| a.lea(eax, dword_ptr(esp + 8)));
        add("push", &|a| a.push(eax));
        add("pop", &|a| a.pop(eax));
        add("ret", &|a| a.ret());
    }
    out
}

/// Что лифтер сделал с одной инструкцией.
///
/// Три исхода, а не два: «отказался», «поднял в операции» и «принял, но не
/// произвёл ни одной операции». Последний законен ровно для `nop` и обязан
/// быть отличим от отказа — иначе тест, названный «отказ, а не молчаливое
/// выпадение», не умеет отличить одно от другого и проходит по обоим.
#[derive(Debug, PartialEq, Eq)]
enum Lifted {
    Refused,
    Empty,
    Ops(usize),
}

fn lift_one(bits: u32, code: &[u8]) -> Lifted {
    let mut decoder = Decoder::with_ip(bits, code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    let mut ir = FuncIr::new();
    match X86Lifter::new(bits).lift(&insn, &mut ir) {
        Err(_) => Lifted::Refused,
        Ok(()) if ir.is_empty() => Lifted::Empty,
        Ok(()) => Lifted::Ops(ir.len()),
    }
}

#[test]
fn every_mnemonic_this_stage_claims_is_actually_lifted() {
    for bits in [64u32, 32] {
        let mut missing = Vec::new();
        for (name, code) in covered(bits) {
            // Ни одна мнемоника переписи не безоперационна, поэтому здесь
            // требуются именно операции: `Empty` для них — такой же провал,
            // как отказ.
            if !matches!(lift_one(bits, &code), Lifted::Ops(_)) {
                missing.push(format!("{name} ({bits}-bit)"));
            }
        }
        assert!(missing.is_empty(), "не поднимаются: {missing:?}");
    }
}

#[test]
fn an_instruction_outside_the_stage_is_refused_not_silently_dropped() {
    // Инструкция, выпавшая из VIR без отказа, превращается в анализ,
    // уверенно рассуждающий о коде, которого он не видел.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.cpuid().expect("cpuid");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Refused);
}

#[test]
fn a_nop_is_accepted_and_produces_nothing_which_is_not_the_same_as_refused() {
    // `nop` — единственная инструкция стадии, законно дающая ноль операций.
    // Тест закрепляет, что это отдельный исход: если однажды `nop` начнёт
    // отказываться, разница будет видна здесь, а не в чужом падении.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.nop().expect("nop");
    let code = a.assemble(0x1000).expect("encodes");
    assert_eq!(lift_one(64, &code), Lifted::Empty);
}
```

- [ ] **Step 5: Запустить всё и убедиться, что проходит**

Run: `cargo test --workspace`
Expected: PASS. Дополнительно: `cargo clippy --workspace --all-targets -- -D warnings` и `cargo fmt --all --check` чисто.

- [ ] **Step 6: Записать покрытие в док-комментарий**

В `crates/vect-lift/src/x86/mod.rs`, над `X86Lifter`, дописать перечень мнемоник, которые стадия поднимает, и строку о том, что перепись в `tests/coverage.rs` это проверяет. Список в комментарии, расходящийся с тестом, — ложь, которую тест поймает.

- [ ] **Step 7: Коммит**

```bash
git add crates/vect-lift
git commit -m "Both widths under the oracle, and a census that makes coverage a number"
```

---

## Что даёт A2 и чего в нём нет

**Есть:** варноды и опкоды, интерпретатор VIR, лифтер целочисленного ядра x86 для обеих ширин, дифференциальный оракул против remu64 с проверкой регистров, флагов, памяти и взятия переходов, перепись покрытия, команда `vectre vir` для осмотра результата.

**Нет намеренно:**

| Чего нет | Где появится |
|---|---|
| SSE/AVX через `INTRINSIC`, x87, строковые операции | A2b |
| `adc`, `sbb`, `mul`, `div`, `imul`, `idiv`, `setcc`, `cmovcc` | A2b |
| Семейство `loop`, сегментные базы, дальние переходы | A2b |
| Разрешение косвенных целей, таблицы переходов, `/guard:cf` | A2b |
| SSA, схлопывание флагов, оракул сохранения семантики | A3 |
| `vect-db`, инкрементальность, оракул кэша | A4 |

### Чем измерять A2b, а не чем его планировали

Порядок в таблице выше — это порядок, в котором список писался, а не порядок
важности. Измерение, сделанное в конце стадии командой `vectre vir` по 120
входным блокам настоящего `notepad.exe` (1094 инструкции, 89 отказов, 91.9%
поднято), говорит другое:

| Мнемоника | Отказов |
|---|---|
| `movdqa` | 48 |
| `xorps` | 11 |
| `movups` | 7 |
| `movdqu` | 6 |
| `int3` | 4 |
| `cmovcc` / `setcc` | 6 |
| `xadd`, `movsd`, `cpuid` | по 2 |
| `sbb` | 1 |

Векторные пересылки — три четверти всех отказов, потому что прологи сохраняют
ими регистры. `adc`/`sbb`/`mul`/`div`, с которых список начинался, дают **одну**
инструкцию на тысячу. A2b надо начинать с SSE через `INTRINSIC`, и решать это
числом, а не порядком, в котором пункты пришли в голову. Измерение повторяемо:
`vectre functions` даёт адреса, `vectre vir` — операции, отказы видны словом
`ОТКАЗ`.

Оговорка к числу: `vectre vir` печатает только входной блок функции, поэтому
выборка смещена в сторону прологов. Полная перепись по всему образу — работа
того же A2b, и она же покажет, держится ли соотношение.

**Открытый вопрос, который A2 не решает.** Оракул сравнивает состояние после **одной** инструкции на **одном** наборе начальных значений. Это ловит неверную семантику, но не ловит семантику, верную на этом наборе и неверную на другом. Прогон каждой формы на множестве случайных состояний — работа A2b, и делать её надо тогда же, когда появится перепись кодировок: гонять сотню состояний на двадцати мнемониках дёшево, на двух тысячах — уже нет.
