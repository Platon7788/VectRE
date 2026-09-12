# Стадия A2c: ноль отказов на пяти образах — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Свести число отказов лифтера на пяти образах A2b с 233 до нуля, закрыть долг A2 по неопределённым флагам и исправить эталон remu64 там, где он расходится с процессором, — так, чтобы каждая новая честная форма была проверена оракулом на 32 состояниях, а ворота стадии печатала команда `vectre census`.

**Architecture:** Сначала интерпретатор учится исполнять IR с переходами по адресу (`Machine::run`) — без этого `rep` не проверить. Затем `rep`-строковые становятся инструкцией-циклом: `vect-disasm` даёт им `Flow::CondJump` с целью в самих себя, лифтер — один виток плюс `CBranch`/`Branch` по адресам; нового опкода нет. Дальше — семейства по убыванию отказов: `cmpxchg` через `select`, долг по флагам, `shrd/shld`, `pushf/popf`, `loop`, интринсики. Последними — правка `execute_xadd` в `../remu64` и ворота «отказов 0».

**Tech Stack:** Rust stable 1.98, edition 2024 · `iced-x86 1.21` (`code_asm` в тестах) · `remu64` (path, dev-only) · `rustc-hash` · `thiserror`

**Spec:** `docs/superpowers/specs/2026-09-11-stage-a2c-zero-refusals-design.md`

**Предшественник:** `docs/superpowers/plans/2026-09-11-stage-a2b-coverage.md` (A2b, слита в `master`), журнал `docs/superpowers/journals/2026-09-11-stage-a2b-journal.md`.

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`. Никаких `#![feature]`.
- **`vect-ir` не знает, что существует x86.** В этой стадии `OpCode` не меняется вовсе.
- **`iced-x86` строго `1.21`** — тот же, что в remu64.
- **Ни одного `+` на адресах** из файла — `checked_add`/`saturating_add`.
- **Флаги — явные присваивания. Флаг, которому SDM не обещает значения, не пишется вовсе** — ни в новых семействах, ни (после задачи 4) в `shift.rs`/`alu.rs`. «Не пишется» в безветвенном IR значит «получает своё прежнее значение через `mux_flag`», как у поворотов.
- **Всё читается до всякой записи** внутри инструкции (правило A2).
- **Оракул — ворота, а не отчёт.** Расхождение с remu64 — дефект лифтера, пока не доказано обратное. Доказательство обратного — SDM плюс измерение на хосте (как для `xadd`); тогда это находка в журнал, а не подгонка.
- **IR внутри инструкции не ветвится.** `rep` — исключение только по форме: его `CBranch`/`Branch` — переходы по адресам инструкций, и CFG их видит.
- **Каждая задача заканчивается зелёными** `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- **Ветка `stage-a2c` в основном чекауте** `D:\GitHub\Rust_Projects\VectRE` — без sibling-worktree (рулинг пользователя 2026-09-11).
- **Код в этом плане — справочный, а не эталонный.** Судья — оракул и тест. Расхождение кода плана с оракулом записывается в журнал стадии.

## Порядок и измерение

Каждая задача, добавляющая инструкции, начинается и заканчивается прогоном
```
cargo run -q --release --bin vectre -- census C:\Windows\System32\kernel32.dll
```
(и остальных четырёх образов); число «отказов: до → после» записывается в сообщение коммита. Стадия закрыта, когда `the_stage_gate_is_zero_refusals_on_every_sample` в `vect-cli/tests/census_test.rs` снят с `#[ignore]` и зелёный.

Образы: `C:\Windows\System32\notepad.exe`, `C:\Windows\System32\kernel32.dll`, `C:\Windows\System32\wintrust.dll`, `C:\Windows\SysWOW64\wintrust.dll`, `C:\Windows\SysWOW64\notepad.exe`.

Ледгер стадии — `docs/superpowers/journals/2026-09-11-stage-a2c-journal.md`: создаётся в задаче 1, дописывается каждой задачей (числа `census`, рулинги, находки).

Измерено на хосте до начала работ (Windows 11, x86-64; программа в scratchpad, не в репозитории):

| Что | Результат | Следствие |
|---|---|---|
| `cmpxchg [m32], r32` при успехе, `rax = 0xDEADBEEF_00000005` | `rax` не тронут: `0xDEADBEEF_00000005` | аккумулятор при успехе **не пишется** — SDM, хост и remu64 согласны |
| `cmpxchg [m32], r32` при неудаче | `rax = 0x6` — верх обнулён | при неудаче — `write_register` с обнулением |
| `xadd rax, rax` при `rax = 3` | `6` | SDM прав, remu64 (даёт 3) — нет |
| `pushfq` в пользовательском коде | `0x206` = бит 1, PF, IF | константа лифтера `0x202` верна |
| `cmpxchg8b` (`rdx:rax = 0xCAFEBABE_11112222:0xDEADBEEF_33334444`, `[m] = 0x1111_2222_3333_4444` — совпадение) | `rax = 0xdeadbeef33334444`, `rdx = 0xcafebabe11112222` (верх сохранён), `[m] = ecx:ebx` | при успехе верхние половины `rdx`/`rax` **не пишутся** — тот же полноширинный выбор в `cmpxchg_pair`, что и у одиночного `cmpxchg`, теперь измерен напрямую |
| `cmpxchg8b` при несовпадении `[m]` | `rax = 0x33334445`, `rdx = 0x11112222` (обе половины расширены нулями) | при неудаче — обычная запись, верх обнуляется |

## Структура файлов

| Файл | Ответственность | Задача |
|---|---|---|
| `crates/vect-vir-interp/src/lib.rs` | `Machine::run`, `Stop`, `InterpError::OutOfFuel`. | 1 |
| `crates/vect-vir-interp/tests/run_test.rs` | **Создать.** Прямая дорожка, переход назад, выход наружу, топливо. | 1 |
| `crates/vect-lift/tests/oracle/mod.rs` | `run_state`/`branch_once` через `Machine::run`; `IF` в начальных флагах эмулятора; `undefined_flags` для сдвигов, логики, `shrd/shld`. | 1, 4, 5, 6 |
| `crates/vect-disasm/src/lib.rs` | `rep` + строковая → `Flow::CondJump` в себя. | 2 |
| `crates/vect-disasm/tests/decode_test.rs`, `crates/vect-analysis/tests/cfg_recovery_test.rs` | `rep movsb` — блок из одной инструкции с двумя рёбрами; `pause`/`endbr64`/`rep ret` — нет. | 2 |
| `crates/vect-lift/src/x86/string.rs` | `rep`/`repe`/`repne` как виток плюс переходы. | 3 |
| `crates/vect-lift/src/x86/cmpxchg.rs` | **Создать.** `cmpxchg`, `cmpxchg8b`, `cmpxchg16b`. | 4 |
| `crates/vect-lift/src/x86/data.rs` | `select` становится `pub(super)`. | 4 |
| `crates/vect-lift/src/x86/shift.rs` | сдвиги не пишут `AF` и `OF` при счётчике > 1; `shrd`/`shld`. | 5, 6 |
| `crates/vect-lift/src/x86/alu.rs` | логические не пишут `AF`. | 5 |
| `crates/vect-lift/src/x86/eflags.rs` | **Создать.** `pushf*`/`popf*`. | 7 |
| `crates/vect-lift/src/x86/regfile.rs` | Документ: какие биты RFLAGS модель хранит, какие — нет; константа `EFLAGS_FIXED = 0x202`. | 7 |
| `crates/vect-lift/src/x86/control.rs` | `loop`, `loope`, `loopne`, `jrcxz`, `jecxz`. | 8 |
| `crates/vect-lift/src/x86/intrinsic.rs` | `mov r/m, sreg` без входов; `unpck*`, `pextr*`, `pinsr*`. | 9 |
| `crates/vect-lift/src/x86/mod.rs` | Диспетчер: новые ветки; док-комментарий. | 3–9, 11 |
| `crates/vect-lift/tests/oracle_mode64.rs`, `oracle_mode32.rs` | Тесты каждого семейства в обоих режимах. | 3–8, 10 |
| `crates/vect-lift/tests/coverage.rs` | Перепись: новые честные формы и интринсики; тесты про отказ `rep`/`loop` переворачиваются. | 3–9 |
| `../remu64/remu64/src/engine/instructions/misc.rs`, `../remu64/remu64/tests/xadd_flags_test.rs` | `execute_xadd`: порядок записи по SDM. | 10 |
| `crates/vect-cli/tests/census_test.rs` | Ворота «отказов 0». | 11 |
| `docs/superpowers/journals/2026-09-11-stage-a2c-journal.md` | **Создать.** Журнал стадии. | 1, 11 |

---

## Task 1: Интерпретатор — `Machine::run` с переходами по адресу

**Files:**
- Modify: `crates/vect-vir-interp/src/lib.rs`
- Create: `crates/vect-vir-interp/tests/run_test.rs`
- Modify: `crates/vect-lift/tests/oracle/mod.rs` (`run_state`, `branch_once`)
- Create: `docs/superpowers/journals/2026-09-11-stage-a2c-journal.md`

**Interfaces:**
- Consumes: `FuncIr::ops() -> impl Iterator<Item = (OpId, &Op)>`, `FuncIr::addr_of(OpId) -> u64`, `Machine::step_op`, `Machine::taken_branch`.
- Produces:
  ```rust
  pub enum Stop { Exit, Left(u64) }
  impl Machine {
      pub fn run(&mut self, ir: &FuncIr, entry: u64, exit: u64, fuel: usize) -> Result<Stop, InterpError>;
  }
  // InterpError::OutOfFuel { fuel: usize }
  ```
  Задача 3 (оракул `rep`) и все тесты оракула исполняются только через `run`.

- [ ] **Step 1: Тесты интерпретатора**

`crates/vect-vir-interp/tests/run_test.rs`:

```rust
//! `Machine::run`: исполнение IR с переходами по адресам инструкций.
//!
//! До этой стадии интерпретатор был степпером — записывал взятый переход и
//! не прыгал. `rep` требует витков, и витки должен крутить исполнитель, а
//! не тест.

use vect_ir::{FuncIr, Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine, Stop};

const REGS: usize = 64;
const R0: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };
const R1: Varnode = Varnode { space: vect_ir::Space::Register, offset: 8, size: 8 };

fn c(v: u64, size: u16) -> Varnode {
    Varnode::constant(v, size)
}

#[test]
fn a_straight_line_runs_to_the_end_and_reports_exit() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(5, 8)]));
    ir.push(0x103, Op::with_output(OpCode::IntAdd, R0, &[R0, c(2, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x106, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 7);
}

#[test]
fn a_backward_branch_loops_until_the_counter_is_spent() {
    // 0x100: CBranch 0x110, (r0 == 0)
    //        r1 = r1 + 1
    //        r0 = r0 - 1
    //        Branch 0x100
    // 0x110: (выход)
    let mut ir = FuncIr::new();
    let zero = Varnode::temp(0, 1);
    ir.push(0x100, Op::with_output(OpCode::IntEqual, zero, &[R0, c(0, 8)]));
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x110, 8), zero]));
    ir.push(0x100, Op::with_output(OpCode::IntAdd, R1, &[R1, c(1, 8)]));
    ir.push(0x100, Op::with_output(OpCode::IntSub, R0, &[R0, c(1, 8)]));
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x100, 8)]));
    let mut m = Machine::new(REGS);
    m.write(&R0, 5).unwrap();
    let stop = m.run(&ir, 0x100, 0x110, 1000).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 0);
    assert_eq!(m.read(&R1).unwrap(), 5);
}

#[test]
fn a_zero_counter_skips_the_body_entirely() {
    let mut ir = FuncIr::new();
    let zero = Varnode::temp(0, 1);
    ir.push(0x100, Op::with_output(OpCode::IntEqual, zero, &[R0, c(0, 8)]));
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x110, 8), zero]));
    ir.push(0x100, Op::with_output(OpCode::IntAdd, R1, &[R1, c(1, 8)]));
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x100, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x110, 100).expect("runs");
    assert_eq!(stop, Stop::Exit);
    assert_eq!(m.read(&R1).unwrap(), 0);
}

#[test]
fn a_branch_to_an_address_without_ops_leaves_and_names_it() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x9000, 8)]));
    ir.push(0x105, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    let stop = m.run(&ir, 0x100, 0x10A, 100).expect("runs");
    assert_eq!(stop, Stop::Left(0x9000));
    assert_eq!(m.read(&R0).unwrap(), 0, "после ухода ничего не исполняется");
}

#[test]
fn a_branch_exactly_to_the_exit_is_an_exit_not_a_departure() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x10A, 8)]));
    ir.push(0x105, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x10A, 100).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 0);
}

#[test]
fn an_endless_loop_runs_out_of_fuel_instead_of_hanging() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::Branch, &[c(0x100, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x110, 50), Err(InterpError::OutOfFuel { fuel: 50 }));
}

#[test]
fn an_entry_without_ops_is_a_departure_before_the_first_step() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x200, 0x300, 10).unwrap(), Stop::Left(0x200));
}

#[test]
fn a_not_taken_cbranch_falls_through_to_the_next_op() {
    let mut ir = FuncIr::new();
    ir.push(0x100, Op::new(OpCode::CBranch, &[c(0x9000, 8), c(0, 1)]));
    ir.push(0x100, Op::with_output(OpCode::Copy, R0, &[c(1, 8)]));
    let mut m = Machine::new(REGS);
    assert_eq!(m.run(&ir, 0x100, 0x110, 10).unwrap(), Stop::Exit);
    assert_eq!(m.read(&R0).unwrap(), 1);
}
```

Проверить в `vect-ir`, что `Varnode { space, offset, size }` — поля открытые (так строит `regfile.rs`); если нет — `Varnode::reg(0, 8)`.

- [ ] **Step 2: Прогнать — ожидается провал компиляции** (`Stop`, `run`, `OutOfFuel` не существуют)

```
cargo test -p vect-vir-interp --test run_test
```

- [ ] **Step 3: Реализация в `lib.rs`**

В `InterpError` добавить:

```rust
    /// Исполнение не дошло до выхода за `fuel` операций. Ошибка, а не
    /// зависание: у `rep` со случайным счётчиком витков было бы до 2⁶⁴, и
    /// тест, формирующий счётчик, обязан это делать сам — топливо лишь
    /// страховка от того, что он забыл.
    #[error("ran out of fuel after {fuel} ops")]
    OutOfFuel { fuel: usize },
```

Новый тип и метод:

```rust
/// Чем закончилось исполнение [`Machine::run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Достигнут адрес выхода — переходом или концом операций.
    Exit,
    /// Взят переход на адрес, для которого в IR нет операций. Это и есть
    /// «ушёл наружу»: оракул сверяет этот адрес с RIP эмулятора.
    Left(u64),
}

impl Machine {
    /// Исполнить `ir` с `entry` до `exit`, прыгая по взятым переходам.
    ///
    /// Карта «адрес → первая операция» строится здесь же, на каждом вызове:
    /// оракул исполняет одну сборку один раз, и хранить карту дольше вызова
    /// незачем. `fuel` — верхняя граница числа операций.
    pub fn run(
        &mut self,
        ir: &FuncIr,
        entry: u64,
        exit: u64,
        fuel: usize,
    ) -> Result<Stop, InterpError> {
        let mut first: FxHashMap<u64, usize> = FxHashMap::default();
        let ops: Vec<&Op> = ir
            .ops()
            .map(|(id, op)| {
                first.entry(ir.addr_of(id)).or_insert(id.index());
                op
            })
            .collect();
        let Some(&start) = first.get(&entry) else {
            return Ok(if entry == exit { Stop::Exit } else { Stop::Left(entry) });
        };
        let mut pc = start;
        let mut spent = 0usize;
        loop {
            if spent == fuel {
                return Err(InterpError::OutOfFuel { fuel });
            }
            spent += 1;
            self.next = None;
            self.step_op(ops[pc])?;
            match self.next.take() {
                Some(target) if target == exit => return Ok(Stop::Exit),
                Some(target) => match first.get(&target) {
                    Some(&at) => pc = at,
                    None => return Ok(Stop::Left(target)),
                },
                None => {
                    pc += 1;
                    if pc == ops.len() {
                        return Ok(Stop::Exit);
                    }
                }
            }
        }
    }
}
```

`OpId::index()` — если у `OpId` нет открытого `index()`, использовать `id.0 as usize` или добавить `pub fn index(self) -> usize` в `vect-ir` (проверить `crates/vect-ir/src/op.rs`; `FuncIr::op` уже зовёт `id.index()`, значит метод есть — проверить видимость).

Конец операций без взятого перехода — `Stop::Exit`, а не `Left`: сборки оракула кончаются на `exit`, и хвост без перехода именно туда и падает.

- [ ] **Step 4: Прогнать тесты интерпретатора — зелёные**

```
cargo test -p vect-vir-interp
```

- [ ] **Step 5: Оракул исполняет через `run`**

В `crates/vect-lift/tests/oracle/mod.rs`, `run_state`: заменить

```rust
        for (_, op) in ir.ops() {
            machine.step_op(op).map_err(interp)?;
        }
```

на

```rust
        // Через `run`, а не степпером: `rep` — цикл по адресу самой
        // инструкции, и крутить его обязан исполнитель. Одна дорожка на все
        // тесты, а не две. Уход наружу здесь — расхождение харнесса: сборки
        // `check` кончаются на `exit`, и переход мимо него — не семантика,
        // а ошибка сборки.
        let end = CODE + code.len() as u64;
        match machine.run(&ir, CODE, end, FUEL).map_err(interp)? {
            Stop::Exit => {}
            Stop::Left(addr) => {
                return Err(OracleError::Interpret(format!("переход наружу на {addr:#x}")));
            }
        }
```

Константа рядом с `STACK`:

```rust
/// Топливо интерпретатора на одно состояние. `rep` со счётчиком до 64 и
/// телом в ~30 операций — около двух тысяч; запас десятикратный.
const FUEL: usize = 20_000;
```

Импорт: `use vect_vir_interp::{Machine, Stop};`.

`branch_once`: заменить цикл из четырёх `lift` + `step_op` на

```rust
        let mut ir = FuncIr::new();
        let mut fallthrough = CODE;
        for _ in 0..4 {
            let mut insn = Instruction::default();
            decoder.decode_out(&mut insn);
            lifter.lift(&insn, &mut ir).map_err(OracleError::Lift)?;
            fallthrough = insn.next_ip();
        }
        let lifted_rip = match machine.run(&ir, CODE, fallthrough, FUEL).map_err(interp)? {
            Stop::Exit => fallthrough,
            Stop::Left(addr) => addr,
        };
```

`clear_branch` и `taken_branch` в оракуле больше не зовутся; в `Machine` они остаются (интерфейс степпера не отменяется).

- [ ] **Step 6: Весь оракул зелёный, как был**

```
cargo test -p vect-lift
```

Ожидание: все тесты A2/A2b проходят без изменений — `run` без взятых переходов эквивалентен степперу.

- [ ] **Step 7: Журнал стадии**

Создать `docs/superpowers/journals/2026-09-11-stage-a2c-journal.md`:

```markdown
# Журнал стадии A2c — ноль отказов

Спек: `docs/superpowers/specs/2026-09-11-stage-a2c-zero-refusals-design.md`.
План: `docs/superpowers/plans/2026-09-11-stage-a2c-zero-refusals.md`.
Ветка: `stage-a2c`, в основном чекауте. База: f9d7292.

## Перепись до начала

345 391 инструкция, 233 отказа: cmpxchg 96, rep stos/movs 96, mov r/m16,sreg 30,
pushfd 5, cmpxchg8b 2, shrd 2, unpckhpd 1, pextrw 1.

## Измерено на хосте до начала

(таблица из плана, раздел «Порядок и измерение»)

## Задачи

### Задача 1 — `Machine::run`
```

- [ ] **Step 8: Ворота и коммит**

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
git add crates/vect-vir-interp crates/vect-lift/tests/oracle/mod.rs docs/superpowers/journals/2026-09-11-stage-a2c-journal.md
git commit -m "Teach the interpreter to follow a branch, so a loop can be run instead of stepped"
```

---

## Task 2: `vect-disasm` — `rep`-строковая есть условный переход в себя

**Files:**
- Modify: `crates/vect-disasm/src/lib.rs` (`decode_at`)
- Modify: `crates/vect-disasm/tests/decode_test.rs`
- Modify: `crates/vect-analysis/tests/cfg_recovery_test.rs`

**Interfaces:**
- Produces: для инструкции с `rep`/`repe`/`repne` **и** `is_string_instruction()` — `Decoded { flow: Flow::CondJump, target: Some(addr), .. }`. Ни одного нового варианта `Flow`.

- [ ] **Step 1: Тесты декодера**

В `decode_test.rs`:

```rust
#[test]
fn a_rep_string_instruction_is_a_conditional_jump_onto_itself() {
    // `rep movsb`: процессор держит RIP на инструкции, пока rcx не
    // обнулится. Для CFG это условный переход с целью в самой инструкции
    // и проваливанием дальше — ровно то, что означает `CondJump`.
    let code = assemble(|a| a.rep().movsb());
    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::CondJump);
    assert_eq!(d.target, Some(ORIGIN));
}

#[test]
fn repne_scasb_and_repe_cmpsb_loop_onto_themselves_too() {
    for code in [assemble(|a| a.repne().scasb()), assemble(|a| a.repe().cmpsb())] {
        let d = Disassembler::new(64).unwrap().decode_at(&code, ORIGIN);
        assert_eq!((d.flow, d.target), (Flow::CondJump, Some(ORIGIN)));
    }
}

#[test]
fn an_f3_prefix_on_a_non_string_instruction_is_not_a_loop() {
    // `pause` (f3 90), `endbr64` (f3 0f 1e fa) и `rep ret` (f3 c3) несут
    // тот же байт и циклами не являются.
    let dis = Disassembler::new(64).unwrap();
    assert_eq!(dis.decode_at(&[0xF3, 0x90], ORIGIN).flow, Flow::Next);
    assert_eq!(dis.decode_at(&[0xF3, 0x0F, 0x1E, 0xFA], ORIGIN).flow, Flow::Next);
    assert_eq!(dis.decode_at(&[0xF3, 0xC3], ORIGIN).flow, Flow::Return);
}

#[test]
fn a_string_instruction_without_rep_is_plain_flow_next() {
    let code = assemble(|a| a.movsb());
    let d = Disassembler::new(64).unwrap().decode_at(&code, ORIGIN);
    assert_eq!((d.flow, d.target), (Flow::Next, None));
}
```

В `cfg_recovery_test.rs`:

```rust
#[test]
fn a_rep_instruction_is_its_own_block_with_an_edge_to_itself_and_onward() {
    // mov rcx, 4 ; rep movsb ; ret  →  три блока: голова, цикл из одной
    // инструкции с ребром на себя и на `ret`, хвост.
    let code = source(|a| {
        a.mov(rcx, 4i64)?;
        a.rep().movsb()?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    assert_eq!(cfg.len(), 3, "head, rep, ret");
    let rep_start = ORIGIN + 7; // mov rcx, imm32 — 7 байт
    let rep = cfg.blocks().find(|b| b.start == rep_start).expect("rep block");
    assert_eq!(rep.end, rep_start + 2, "rep movsb — два байта, блок из одной инструкции");
    assert!(rep.succs.iter().any(|&s| cfg.block(s).start == rep_start), "ребро на себя");
    assert!(rep.succs.iter().any(|&s| cfg.block(s).start == rep_start + 2), "ребро дальше");
    assert_eq!(rep.succs.len(), 2);
}
```

Проверить в `crates/vect-analysis/src/cfg_recovery.rs`, как называются итератор блоков и поля (`blocks()`, `start`, `end`, `succs`; `succs` — индексы или адреса) и подправить тест под реальный API; смысл теста не меняется.

- [ ] **Step 2: Прогнать — новые тесты красные**

```
cargo test -p vect-disasm --test decode_test
cargo test -p vect-analysis --test cfg_recovery_test
```

- [ ] **Step 3: Реализация в `decode_at`**

После `let flow = match insn.flow_control() { … };` вставить:

```rust
        // Строковая с `rep`/`repe`/`repne` — цикл в одной инструкции: RIP
        // стоит на ней, пока счётчик не обнулится, и прерывание возобновляет
        // её с того же адреса. Для графа это условный переход с целью в
        // себя и проваливанием дальше — ровно `CondJump`, нового варианта не
        // нужно. Оба признака сразу: `pause`, `endbr64`, `rep ret` несут тот
        // же байт `f3` и не циклы. `f2` на `stos`/`movs`/`lods` процессор
        // трактует как `rep` — и здесь так же. `ins`/`outs` — тоже строковые
        // и тоже петля; лифтер им откажет, граф о них скажет правду.
        let repeats = (insn.has_rep_prefix() || insn.has_repne_prefix())
            && insn.is_string_instruction();
        let (flow, target) = if repeats {
            (Flow::CondJump, Some(addr))
        } else {
            let target = matches!(flow, Flow::Jump | Flow::CondJump | Flow::Call)
                .then(|| insn.near_branch_target())
                .filter(|&t| t != 0);
            (flow, target)
        };
```

и убрать прежнее вычисление `target`. `is_string_instruction()` — метод `iced_x86::Instruction`; `has_repe_prefix()` — тот же байт, что `has_rep_prefix()`, спрашивать дважды не нужно.

- [ ] **Step 4: Тесты зелёные; реальные образы не сломались**

```
cargo test -p vect-disasm -p vect-analysis -p vect-cli
```

`real_image_test.rs` и `census_test.rs` числа блоков не прибивают; если что-то в них упало — это находка, в журнал.

- [ ] **Step 5: Коммит**

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
git add crates/vect-disasm crates/vect-analysis/tests
git commit -m "A rep string instruction is a conditional jump onto itself, and the graph says so"
```

---

## Task 3: `rep`/`repe`/`repne` — виток плюс переходы

**Files:**
- Modify: `crates/vect-lift/src/x86/string.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs` (док-комментарий: строка про `rep` переезжает из «не поднимает» в таблицу)
- Modify: `crates/vect-lift/tests/oracle_mode64.rs`, `oracle_mode32.rs`
- Modify: `crates/vect-lift/tests/coverage.rs`

**Interfaces:**
- Consumes: `Machine::run` (через оракул), `Flow::CondJump` в себя (граф; лифтеру не нужен).
- Produces: IR вида `CBranch next,(rcx==0); <тело>; rcx−=1; [CBranch next,(ZF≠cond)]; Branch self`.

- [ ] **Step 1: Тесты оракула — 64 бит**

В `oracle_mode64.rs`:

```rust
#[test]
fn rep_stos_and_movs_run_rcx_times_and_leave_rcx_at_zero() {
    // `and rcx, 63` — формирование счётчика внутри сборки, как делитель у
    // `div`: случайный rcx — до 2⁶⁴ витков. Ноль тоже случается (состояние
    // #1) — тело не должно выполниться ни разу. Адреса — внутри страницы с
    // запасом 64·8 в обе стороны: состояние #7 поднимает DF.
    let mut o = Oracle::new(64);
    for (name, build) in [
        ("rep stosb", (|a: &mut CodeAssembler| a.rep().stosb()) as fn(&mut CodeAssembler) -> Result<(), IcedError>),
        ("rep stosw", |a| a.rep().stosw()),
        ("rep stosd", |a| a.rep().stosd()),
        ("rep stosq", |a| a.rep().stosq()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
    for (name, build) in [
        ("rep movsb", (|a: &mut CodeAssembler| a.rep().movsb()) as fn(&mut CodeAssembler) -> Result<(), IcedError>),
        ("rep movsw", |a| a.rep().movsw()),
        ("rep movsd", |a| a.rep().movsd()),
        ("rep movsq", |a| a.rep().movsq()),
        ("rep lodsb", |a| a.rep().lodsb()),
        ("rep lodsq", |a| a.rep().lodsq()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rsi, qword_ptr(rsp - 0x300))?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
}

#[test]
fn repe_and_repne_scas_cmps_stop_on_the_flag_or_the_counter() {
    // Страница в состояниях #1/#2 однородна — `repe cmpsb` бежит до конца
    // счётчика; в случайных — останавливается на первом различии. Оба исхода
    // нужны, и оба есть. Флаги — последнего витка; при rcx = 0 — не тронуты.
    let mut o = Oracle::new(64);
    for (name, build) in [
        ("repe scasb", (|a: &mut CodeAssembler| a.repe().scasb()) as fn(&mut CodeAssembler) -> Result<(), IcedError>),
        ("repne scasb", |a| a.repne().scasb()),
        ("repe scasd", |a| a.repe().scasd()),
        ("repne scasq", |a| a.repne().scasq()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
    for (name, build) in [
        ("repe cmpsb", (|a: &mut CodeAssembler| a.repe().cmpsb()) as fn(&mut CodeAssembler) -> Result<(), IcedError>),
        ("repne cmpsb", |a| a.repne().cmpsb()),
        ("repe cmpsq", |a| a.repe().cmpsq()),
        ("repne cmpsw", |a| a.repne().cmpsw()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rsi, qword_ptr(rsp - 0x300))?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
}

#[test]
fn a_rep_with_a_zero_counter_touches_nothing() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.xor(rcx, rcx)?;
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.rep().stosq()
    })
    .expect("rep stosq, rcx = 0");
}

#[test]
fn the_rep_gate_can_fail() {
    // Ворота, которые не могут упасть, — не ворота: испорченный подъём
    // обязан разойтись по памяти или регистрам.
    let mut o = Oracle::new(64);
    assert!(matches!(
        o.check_against_wrong_lift(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            a.rep().stosq()
        }),
        Err(OracleError::Diverged(_))
    ));
}
```

Если `rsp - 0x300` не принимается `code_asm` — `qword_ptr(rsp - 0x300i32)` или `qword_ptr(rsp + (-0x300i32))`; смысл: источник на `DATA + 0x500`, приёмник на `DATA + 0x900`, оба с запасом ≥ 512 байт в обе стороны внутри `DATA..DATA+0x1000`.

- [ ] **Step 2: Тесты оракула — 32 бит** (в `oracle_mode32.rs`, те же формы с `ecx`/`esi`/`edi`/`esp`, без `q`-ширин):

```rust
#[test]
fn rep_string_ops_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.rep().stosd()
    })
    .expect("rep stosd");
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(esi, dword_ptr(esp - 0x300))?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.rep().movsd()
    })
    .expect("rep movsd");
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(esi, dword_ptr(esp - 0x300))?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.repe().cmpsb()
    })
    .expect("repe cmpsb");
    o.check(|a| {
        a.and(ecx, 63i32)?;
        a.lea(edi, dword_ptr(esp + 0x100))?;
        a.repne().scasb()
    })
    .expect("repne scasb");
}
```

- [ ] **Step 3: Прогнать — красные с `Unsupported("… с rep")`**

```
cargo test -p vect-lift --test oracle_mode64 rep_
```

- [ ] **Step 4: Реализация в `string.rs`**

Заменить отказ на `rep` и хвост функции. Новый разбор префикса:

```rust
/// Как инструкция повторяется.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Repeat {
    /// Без префикса: один раз.
    Once,
    /// `rep`: пока счётчик не ноль.
    WhileCount,
    /// `repe`/`repne`: пока счётчик не ноль и `ZF` равен этому значению.
    WhileCountAndZf(u64),
}

/// `f3` на `stos`/`movs`/`lods` — простой `rep` (и `f2` там же — тоже:
/// процессор их не различает); на `scas`/`cmps` `f3` — `repe`, `f2` — `repne`.
fn repeat(insn: &Instruction, kind: Kind) -> Repeat {
    let f3 = insn.has_rep_prefix() || insn.has_repe_prefix();
    let f2 = insn.has_repne_prefix();
    if !(f3 || f2) {
        return Repeat::Once;
    }
    match kind {
        Kind::Scas | Kind::Cmps => Repeat::WhileCountAndZf(u64::from(f3)),
        Kind::Stos | Kind::Movs | Kind::Lods => Repeat::WhileCount,
    }
}
```

В `lift_string`, после проверок префиксов и до `let mut e = Emitter::new(...)`:

```rust
        let rep = repeat(insn, kind);
```

Сразу после `let mut e = Emitter::new(out, insn.ip());` и объявления `si`/`di`/`acc`:

```rust
        // `rcx` — шириной адреса: в 32-битном режиме это `ecx`. Смещение 8
        // — порядок кодирования x86, как у `si`/`di` ниже.
        let cx = Varnode::reg(8, ptr);
        let next = Varnode::constant(insn.next_ip(), 8);
        let this = Varnode::constant(insn.ip(), 8);

        // Виток начинается с проверки счётчика: при нуле тело не исполняется
        // ни разу, и флаги `scas`/`cmps` остаются какими были — как на
        // процессоре. Переход — на следующую инструкцию по адресу; CFG
        // видит его ребром «дальше», интерпретатор — выходом из цикла.
        if rep != Repeat::Once {
            let spent = e.temp(1);
            e.binary(OpCode::IntEqual, spent, cx, Varnode::constant(0, ptr));
            e.push(Op::new(OpCode::CBranch, &[next, spent]));
        }
```

После обновления `si`/`di` в конце функции (перед `Ok(())`):

```rust
        match rep {
            Repeat::Once => {}
            Repeat::WhileCount | Repeat::WhileCountAndZf(_) => {
                e.binary(OpCode::IntSub, cx, cx, Varnode::constant(1, ptr));
                if let Repeat::WhileCountAndZf(want) = rep {
                    // `repe` продолжает при ZF = 1, `repne` — при ZF = 0;
                    // выход — когда ZF не тот.
                    let stop = e.temp(1);
                    e.binary(OpCode::IntNotEqual, stop, ZF, Varnode::constant(want, 1));
                    e.push(Op::new(OpCode::CBranch, &[next, stop]));
                }
                // Назад на себя: RIP процессора стоит на этой инструкции,
                // пока цикл не кончится, — переход говорит ровно это.
                e.push(Op::new(OpCode::Branch, &[this]));
            }
        }
```

`ZF` — из `super::regfile` (расширить `use super::regfile::{CF, DF, OF, ZF};`). Проверка `rcx == 0` **до** тела и декремент **после** — так процессор и делает: `rep` с `rcx = 0` — ноль витков, а не 2⁶⁴.

Док-комментарий модуля: заменить абзац «`rep`-формы отказывают …» на:

```rust
//! `rep`-формы — цикл, выраженный переходами по адресам: проверка счётчика,
//! один виток, декремент, для `repe`/`repne` — проверка `ZF`, и переход на
//! саму инструкцию. RIP процессора стоит на `rep movsb`, пока `rcx` не
//! обнулится, — IR говорит то же самое, и CFG видит блок с ребром на себя
//! (`vect-disasm` даёт таким инструкциям `CondJump` в себя).
```

- [ ] **Step 5: Оракул зелёный**

```
cargo test -p vect-lift --test oracle_mode64 --test oracle_mode32
```

Если расходится по флагам `scas`/`cmps` при `rcx = 0`: убедиться, что `CBranch next` стоит **до** `compare_flags`. Если по `rcx` после `repe`: у remu64 счётчик уменьшается до проверки `ZF` — как в SDM и как здесь.

- [ ] **Step 6: Мутационные ворота — три мутации, которые обязаны падать**

Добавить в `oracle_mode64.rs` тест, использующий подмену подъёма. Оракул умеет портить только состояние (`Sabotage`), не IR; для мутаций IR — тест уровня `coverage.rs`, читающий форму IR:

```rust
#[test]
fn a_rep_lift_has_the_loop_shape_the_processor_has() {
    // f3 48 ab — rep stosq. Форма: первая операция управления — CBranch на
    // next; последняя — Branch на сам адрес; между ними ровно один
    // декремент rcx. Мутация без декремента исчерпала бы топливо, без
    // проверки счётчика — не тронула бы память при rcx = 0; обе формы
    // здесь запрещены структурно, а семантика — оракулом.
    use vect_ir::{OpCode, Space};
    let ir = ir_of(&[0xF3, 0x48, 0xAB]);
    let ops: Vec<_> = ir.ops().map(|(_, op)| op.clone()).collect();
    let first_ctl = ops.iter().find(|op| op.code == OpCode::CBranch).expect("CBranch next");
    assert_eq!(first_ctl.inputs[0].offset, 0x1000 + 3, "цель — следующая инструкция");
    let last = ops.last().unwrap();
    assert_eq!(last.code, OpCode::Branch);
    assert_eq!(last.inputs[0].offset, 0x1000, "цель — сама инструкция");
    let decrements = ops
        .iter()
        .filter(|op| {
            op.code == OpCode::IntSub
                && op.output.map(|o| o.space == Space::Register && o.offset == 8).unwrap_or(false)
        })
        .count();
    assert_eq!(decrements, 1, "ровно один декремент rcx");
}
```

(`ir_of` уже есть в `coverage.rs`.) Тест `rep_string_forms_are_refused_by_the_lifter_not_by_the_decoder` **удалить** — его утверждение больше не верно; на его место — этот.

- [ ] **Step 7: Перепись**

В `coverage.rs`, `covered(bits)`: к общим формам (`SCALAR_FORMS` или аналогичный список для обоих режимов) добавить:

```rust
        ("rep stosb", |a| a.rep().stosb()),
        ("rep stosd", |a| a.rep().stosd()),
        ("rep movsb", |a| a.rep().movsb()),
        ("rep movsd", |a| a.rep().movsd()),
        ("rep lodsb", |a| a.rep().lodsb()),
        ("repe cmpsb", |a| a.repe().cmpsb()),
        ("repne scasb", |a| a.repne().scasb()),
        ("repe scasd", |a| a.repe().scasd()),
```

и в 64-битный список `("rep stosq", |a| a.rep().stosq())`, `("rep movsq", |a| a.rep().movsq())`.

- [ ] **Step 8: Перепись образов и коммит**

```
cargo run -q --release --bin vectre -- census C:\Windows\SysWOW64\wintrust.dll
```

Ожидание: `Stosd_m32_EAX` и `Movsd_m32_m32` исчезают из отказов на всех пяти образах (−96). Записать числа в журнал.

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
git add crates/vect-lift docs/superpowers/journals/2026-09-11-stage-a2c-journal.md
git commit -m "Lift rep as the loop it is: one pass, a counter, and a branch back onto the instruction"
```

---

## Task 4: `cmpxchg`, `cmpxchg8b`, `cmpxchg16b`

**Files:**
- Create: `crates/vect-lift/src/x86/cmpxchg.rs`
- Modify: `crates/vect-lift/src/x86/data.rs` (`select` → `pub(super)`)
- Modify: `crates/vect-lift/src/x86/mod.rs` (ветка диспетчера, `mod cmpxchg;`)
- Modify: `crates/vect-lift/tests/oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- Consumes: `data::select(e, cond, a, b) -> Varnode`; `operand::{read_place, write_place, write_register}`; `alu::{alu_result_flags, aux_flag}`.
- Produces: `X86Lifter::lift_cmpxchg(&self, insn, out) -> Result<(), LiftError>`.

- [ ] **Step 1: Тесты оракула — 64 бит**

```rust
#[test]
fn cmpxchg_writes_the_destination_always_and_the_accumulator_only_on_mismatch() {
    // Состояния с равными rax и [m] — не случайность: `mov [rsp+8], rax`
    // перед половиной форм делает сравнение успешным, вторая половина
    // сравнивает со случайной страницей. Измерено на хосте: при успехе
    // rax не тронут (верх 32-битной формы сохраняется), при неудаче — eax
    // пишется с обнулением верха.
    let mut o = Oracle::new(64);
    o.check(|a| a.cmpxchg(rcx, rdx)).expect("cmpxchg r64, r64");
    o.check(|a| a.cmpxchg(ecx, edx)).expect("cmpxchg r32, r32");
    o.check(|a| a.cmpxchg(cx, dx)).expect("cmpxchg r16, r16");
    o.check(|a| a.cmpxchg(cl, dl)).expect("cmpxchg r8, r8");
    o.check(|a| a.cmpxchg(qword_ptr(rsp + 8), rdx)).expect("cmpxchg m64, r64");
    o.check(|a| a.cmpxchg(dword_ptr(rsp + 8), edx)).expect("cmpxchg m32, r32");
    o.check(|a| {
        a.mov(qword_ptr(rsp + 8), rax)?;
        a.cmpxchg(qword_ptr(rsp + 8), rdx)
    })
    .expect("cmpxchg m64 on success");
    o.check(|a| {
        a.mov(dword_ptr(rsp + 8), eax)?;
        a.cmpxchg(dword_ptr(rsp + 8), edx)
    })
    .expect("cmpxchg m32 on success keeps the upper half of rax");
    o.check(|a| {
        a.mov(rcx, rax)?;
        a.lock().cmpxchg(qword_ptr(rsp + 8), rcx)
    })
    .expect("lock cmpxchg");
    o.check(|a| a.cmpxchg(rax, rax)).expect("cmpxchg rax, rax");
}

#[test]
fn cmpxchg8b_and_16b_compare_the_pair_and_write_only_zf() {
    // `cmpxchg16b` требует 16-байтного выравнивания: STACK = DATA + 0x800.
    let mut o = Oracle::new(64);
    o.check(|a| a.cmpxchg8b(qword_ptr(rsp + 8))).expect("cmpxchg8b");
    o.check(|a| {
        a.mov(dword_ptr(rsp + 8), eax)?;
        a.mov(dword_ptr(rsp + 12), edx)?;
        a.cmpxchg8b(qword_ptr(rsp + 8))
    })
    .expect("cmpxchg8b on success");
    o.check(|a| a.cmpxchg16b(xmmword_ptr(rsp + 16))).expect("cmpxchg16b");
    o.check(|a| {
        a.mov(qword_ptr(rsp + 16), rax)?;
        a.mov(qword_ptr(rsp + 24), rdx)?;
        a.cmpxchg16b(xmmword_ptr(rsp + 16))
    })
    .expect("cmpxchg16b on success");
}

#[test]
fn the_cmpxchg_gate_can_fail() {
    let mut o = Oracle::new(64);
    assert!(matches!(
        o.check_against_wrong_lift(|a| a.cmpxchg(rcx, rdx)),
        Err(OracleError::Diverged(_))
    ));
}
```

Если remu64 отказывает на `cmpxchg16b` (`execute_cmpxchg16b` есть; проверить, что диспетчер его зовёт) — это находка в журнал, а форма проверяется интерпретаторным тестом с измеренным на хосте значением, как `xadd` в A2b.

32 бит (`oracle_mode32.rs`):

```rust
#[test]
fn cmpxchg_agrees_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.cmpxchg(ecx, edx)).expect("cmpxchg r32, r32");
    o.check(|a| a.cmpxchg(dword_ptr(esp + 8), edx)).expect("cmpxchg m32, r32");
    o.check(|a| {
        a.mov(dword_ptr(esp + 8), eax)?;
        a.cmpxchg(dword_ptr(esp + 8), edx)
    })
    .expect("cmpxchg m32 on success");
    o.check(|a| a.cmpxchg8b(qword_ptr(esp + 8))).expect("cmpxchg8b");
    o.check(|a| {
        a.mov(dword_ptr(esp + 8), eax)?;
        a.mov(dword_ptr(esp + 12), edx)?;
        a.cmpxchg8b(qword_ptr(esp + 8))
    })
    .expect("cmpxchg8b on success");
}
```

- [ ] **Step 2: Прогнать — красные (`Unsupported("Cmpxchg")`)**

- [ ] **Step 3: Реализация `cmpxchg.rs`**

```rust
//! `cmpxchg`, `cmpxchg8b`, `cmpxchg16b`: сравнение с аккумулятором и
//! запись по исходу — без ветвления, через `select`, как `cmovcc`.
//!
//! `cmpxchg r/m, r`: флаги — полная формула `cmp acc, dst`; при равенстве
//! `dst = src`, иначе `acc = dst`. Запись в `dst` безусловна — процессор
//! не делает заблокированного чтения без записи, и при неравенстве пишет
//! туда же прочитанное. Аккумулятор при успехе **не** пишется: измерено на
//! хосте — `cmpxchg [m32], r32` при равенстве оставляет верх `rax` как был.
//! Безветвенно это «записать в полную ширину то, что там было»: для
//! 32-битной формы в 64-битном режиме выбирается между полным `rax` и
//! расширенным нулями прочитанным, и `Copy` в восемь байт.
//!
//! `cmpxchg8b m64` / `cmpxchg16b m128`: `edx:eax` (`rdx:rax`) против `[m]`;
//! при равенстве `[m] = ecx:ebx`, иначе `edx:eax = [m]`. Пишется только
//! `ZF`. Пара собирается `Piece` и раздаётся `SubPiece`.

use iced_x86::{Instruction, Mnemonic, Register};
use vect_ir::{Op, OpCode, Varnode};

use super::alu::{alu_result_flags, aux_flag};
use super::data::select;
use super::operand::{Emitter, effective_address, read_place, write_place};
use super::regfile::{self, CF, OF, ZF};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_cmpxchg(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        match insn.mnemonic() {
            Mnemonic::Cmpxchg => self.cmpxchg(insn, out),
            Mnemonic::Cmpxchg8b | Mnemonic::Cmpxchg16b => self.cmpxchg_pair(insn, out),
            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }

    fn cmpxchg(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());

        // Всё читается до всякой записи: `dst` вместе с адресом (`read_place`
        // — адрес считается один раз), затем `src`, затем аккумулятор.
        let dst = read_place(&mut e, insn, 0, ptr)?;
        let src = super::operand::read_operand(&mut e, insn, 1, ptr)?;
        let w = dst.value.size;
        if src.size != w {
            return Err(LiftError::Unsupported(format!(
                "Cmpxchg: ширины операндов {w} и {} разошлись",
                src.size
            )));
        }
        let acc_name = match w {
            1 => Register::AL,
            2 => Register::AX,
            4 => Register::EAX,
            8 => Register::RAX,
            _ => return Err(LiftError::Unsupported(format!("Cmpxchg шириной {w}"))),
        };
        let acc = regfile::varnode_of(acc_name).expect("аккумулятор есть в модели");
        let old = e.temp(w);
        e.unary(OpCode::Copy, old, dst.value);

        // Флаги `cmp acc, old` — все шесть определены.
        let diff = e.temp(w);
        e.binary(OpCode::IntSub, diff, acc, old);
        e.binary(OpCode::IntLess, CF, acc, old);
        e.binary(OpCode::IntSBorrow, OF, acc, old);
        aux_flag(&mut e, acc, old, true);
        alu_result_flags(&mut e, diff);
        let eq = e.temp(1);
        e.unary(OpCode::Copy, eq, ZF);

        // Приёмник — всегда: при равенстве источник, иначе то, что там было.
        let new_dst = select(&mut e, eq, src, old);
        write_place(&mut e, insn, 0, &dst, new_dst, ptr, bits)?;

        // Аккумулятор — при неравенстве получает `old`, при равенстве
        // остаётся каким был, включая верх `rax` у 32-битной формы.
        if bits == 64 && w == 4 {
            let full = Varnode::reg(0, 8);
            let old_wide = e.temp(8);
            e.unary(OpCode::IntZExt, old_wide, old);
            let chosen = select(&mut e, eq, full, old_wide);
            e.unary(OpCode::Copy, full, chosen);
        } else {
            let chosen = select(&mut e, eq, acc, old);
            e.unary(OpCode::Copy, acc, chosen);
        }
        Ok(())
    }

    fn cmpxchg_pair(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let half: u16 = if insn.mnemonic() == Mnemonic::Cmpxchg8b { 4 } else { 8 };
        let (ax, dx, bx, cx) = if half == 4 {
            (Register::EAX, Register::EDX, Register::EBX, Register::ECX)
        } else {
            (Register::RAX, Register::RDX, Register::RBX, Register::RCX)
        };
        let name = |r: Register| regfile::varnode_of(r).expect("общий регистр есть в модели");

        let addr = effective_address(&mut e, insn, ptr)?;
        let mem = e.temp(half * 2);
        e.unary(OpCode::Load, mem, addr);
        let expect = e.temp(half * 2);
        e.binary(OpCode::Piece, expect, name(dx), name(ax));
        let replacement = e.temp(half * 2);
        e.binary(OpCode::Piece, replacement, name(cx), name(bx));

        e.binary(OpCode::IntEqual, ZF, expect, mem);
        let eq = e.temp(1);
        e.unary(OpCode::Copy, eq, ZF);

        let new_mem = select(&mut e, eq, replacement, mem);
        e.push(Op::new(OpCode::Store, &[addr, new_mem]));

        // `edx:eax` при равенстве остаются собой, иначе получают `[m]`.
        // В 64-битном режиме у `cmpxchg8b` это 32-битные имена с обнулением
        // верха при записи — `write_register` знает это правило.
        let new_pair = select(&mut e, eq, expect, mem);
        let lo = e.temp(half);
        let hi = e.temp(half);
        e.binary(OpCode::SubPiece, lo, new_pair, Varnode::constant(0, 1));
        e.binary(OpCode::SubPiece, hi, new_pair, Varnode::constant(u64::from(half), 1));
        super::operand::write_register(&mut e, ax, lo, bits).expect("eax есть в модели");
        super::operand::write_register(&mut e, dx, hi, bits).expect("edx есть в модели");
        Ok(())
    }
}
```

Проверить порядок аргументов `Piece` в `mul.rs` (`accumulator_pair`) — старшая часть первым входом, как в доке опкода (`out = in0:in1`). Для 16-байтных `select` ширина `a.size` = 16 — `Emitter::temp` допускает.

Про `cmpxchg8b` при успехе в 64-битном режиме: SDM пишет `edx:eax` только при неравенстве; здесь `write_register` пишет их всегда (при равенстве — собой же), что обнуляет верх `rdx`/`rax`. Если оракул разойдётся именно на этом (верх `rax` после успешного `cmpxchg8b`) — сделать, как в `cmpxchg`: выбор в полной ширине между `Varnode::reg(0, 8)` и расширенным куском. Проверяет тест `cmpxchg8b on success` — состояния с ненулевым верхом `rax` есть.

В `data.rs`: `fn select` → `pub(super) fn select`. В `mod.rs`: `mod cmpxchg;` и ветка

```rust
            Mnemonic::Cmpxchg | Mnemonic::Cmpxchg8b | Mnemonic::Cmpxchg16b => {
                self.lift_cmpxchg(insn, out)
            }
```

- [ ] **Step 4: Оракул зелёный; перепись**

В `coverage.rs`: общие формы `("cmpxchg", |a| a.cmpxchg(eax, ecx))`, `("cmpxchg m, r", |a| a.cmpxchg(dword_ptr(esp_or_rsp + 8), ecx))` (по режиму), `("cmpxchg8b", …)`; 64-битная `("cmpxchg16b", |a| a.cmpxchg16b(xmmword_ptr(rsp + 16)))`.

- [ ] **Step 5: Перепись образов и коммит**

Ожидание: `Cmpxchg_rm32_r32`, `Cmpxchg_rm64_r64`, `Cmpxchg8b_m64` исчезают (−98).

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
git add crates/vect-lift docs/superpowers/journals/2026-09-11-stage-a2c-journal.md
git commit -m "Lift cmpxchg as a compare and a select, writing the accumulator only where the processor does"
```

---

## Task 5: Долг A2 — сдвиги и логика не пишут неопределённые флаги

**Files:**
- Modify: `crates/vect-lift/src/x86/shift.rs` (`lift_shift`)
- Modify: `crates/vect-lift/src/x86/alu.rs` (`And`/`Test`/`Or`/`Xor`)
- Modify: `crates/vect-lift/tests/oracle/mod.rs` (`undefined_flags`)
- Modify: `crates/vect-lift/src/x86/mod.rs` (док-комментарий: убрать оговорку про два семейства A2)

**Interfaces:**
- Produces: `undefined_flags` возвращает `AF` для `Shl|Shr|Sar|And|Or|Xor|Test` и `OF` для сдвигов при счётчике не из `{0, 1}`.

Порядок обязателен: сначала лифтер, потом тест показывает расхождение, потом расширение оракула.

- [ ] **Step 1: Лифтер — сдвиги**

В `lift_shift` заменить

```rust
        let of_when_shifted = e.temp(1);
        mux_flag(&mut e, of_when_shifted, of_at_one, is_one, Varnode::constant(0, 1), not_one);
        mux_flag(&mut e, OF, of_when_shifted, nonzero, OF, not_nonzero);

        // AF после сдвига не определён вовсе; эта машина его обнуляет.
        mux_flag(&mut e, AF, Varnode::constant(0, 1), nonzero, AF, not_nonzero);
```

на

```rust
        // OF определён только при счётчике-единице; при большем SDM его не
        // задаёт — и он не пишется: прежнее значение остаётся, как у
        // поворотов. Первая редакция обнуляла его, потому что так делал
        // remu64, — тюнинг под эмулятор, а не под архитектуру.
        mux_flag(&mut e, OF, of_at_one, is_one, OF, not_one);

        // AF после сдвига не определён — и не пишется вовсе.
```

Импорт `AF` из `regfile` в `shift.rs` — убрать, если больше не используется (clippy `-D warnings`).

- [ ] **Step 2: Лифтер — логика**

В `lift_alu`, ветки `And | Test`, `Or`, `Xor`: убрать строку `e.unary(OpCode::Copy, AF, Varnode::constant(0, 1));` и комментарий про «эта машина обнуляет»; заменить одним комментарием у первой ветки:

```rust
                // AF после логической операции SDM не задаёт — и он не
                // пишется. Оракул его для этих мнемоник не сравнивает.
```

- [ ] **Step 3: Прогнать оракул — ожидается расхождение по `AF` (и `OF` у сдвигов)**

```
cargo test -p vect-lift --test oracle_mode64 2>&1 | grep -E "AF|OF|panicked" | head
```

Ожидание: тесты `and`/`or`/`xor`/`test`/`shl`/`shr`/`sar` падают с `Diverged { what: "AF" … }` или `"OF"`. Это и есть доказательство, что расширение ниже что-то исключает. Записать в журнал имя первого упавшего теста и номер состояния.

- [ ] **Step 4: Оракул — `undefined_flags`**

В `undefined_flags` добавить ветки:

```rust
        // «The AF flag is undefined.» — для and/or/xor/test.
        M::And | M::Or | M::Xor | M::Test => Flags::AF,
        // «The OF flag is affected only for 1-bit shifts; otherwise, it is
        // undefined. … The AF flag is undefined.» — при ненулевом счётчике;
        // при нуле после маски флаги не тронуты, и это определено. Та же
        // форма, что у поворотов: счётчик из кодировки маскируется шириной;
        // у формы с `cl` счётчик в состоянии — OF и AF не сравниваются.
        M::Shl | M::Shr | M::Sar => {
            if insn.op1_kind() != OpKind::Immediate8 {
                return Flags::OF | Flags::AF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 => Flags::empty(),
                1 => Flags::AF,
                _ => Flags::OF | Flags::AF,
            }
        }
```

`shl r, 1` (кодировка `D1 /4`) — у iced `op1_kind()` = `Immediate8`, значение 1; проверить, что `insn.immediate8()` отвечает 1 для этой формы (если нет — `insn.immediate(1)`).

- [ ] **Step 5: Оракул зелёный**

```
cargo test -p vect-lift
```

- [ ] **Step 6: Документация**

В `mod.rs`, строка таблицы «Умножение и деление»: убрать предложение «Два семейства A2 ему пока не следуют: … здесь не тронут.» и заменить на «Это правило каждого семейства лифтера, включая сдвиги и логику A2 — с A2c.»

- [ ] **Step 7: Коммит**

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
git add crates/vect-lift docs/superpowers/journals/2026-09-11-stage-a2c-journal.md
git commit -m "Shifts and logic stop writing the flags the manual leaves undefined, and the oracle stops asking"
```

---

## Task 6: `shrd`, `shld`

**Files:**
- Modify: `crates/vect-lift/src/x86/shift.rs` (`lift_double_shift`)
- Modify: `crates/vect-lift/src/x86/mod.rs` (ветка)
- Modify: `crates/vect-lift/tests/oracle/mod.rs` (`undefined_flags`: `Shrd | Shld`)
- Modify: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- Consumes: `masked_count`, `mux_flag`, `msb_of`, `bit_of` из `shift.rs`; `alu_result_flags`.
- Produces: `X86Lifter::lift_double_shift`.

- [ ] **Step 1: Тесты оракула**

`oracle_mode64.rs`:

```rust
#[test]
fn double_shifts_agree_on_result_cf_and_of_at_one() {
    // Счётчики: 1 (OF определён), 3, 31, 63, 64 (маска даёт ноль — флаги не
    // тронуты) и `cl` из состояния. Для 16-битных форм — только 1..=16:
    // счётчик больше ширины SDM оставляет неопределённым.
    let mut o = Oracle::new(64);
    for n in [1u32, 3, 31, 63, 64] {
        o.check(|a| a.shrd(rax, rcx, n)).unwrap_or_else(|e| panic!("shrd r64 by {n}: {e:?}"));
        o.check(|a| a.shld(rax, rcx, n)).unwrap_or_else(|e| panic!("shld r64 by {n}: {e:?}"));
    }
    for n in [1u32, 3, 31, 32] {
        o.check(|a| a.shrd(eax, ecx, n)).unwrap_or_else(|e| panic!("shrd r32 by {n}: {e:?}"));
        o.check(|a| a.shld(eax, ecx, n)).unwrap_or_else(|e| panic!("shld r32 by {n}: {e:?}"));
    }
    for n in [1u32, 7, 16] {
        o.check(|a| a.shrd(ax, cx, n)).unwrap_or_else(|e| panic!("shrd r16 by {n}: {e:?}"));
        o.check(|a| a.shld(ax, cx, n)).unwrap_or_else(|e| panic!("shld r16 by {n}: {e:?}"));
    }
    o.check(|a| a.shrd(rax, rdx, cl)).expect("shrd r64, r64, cl");
    o.check(|a| a.shld(rax, rdx, cl)).expect("shld r64, r64, cl");
    o.check(|a| a.shrd(qword_ptr(rsp + 8), rcx, 5u32)).expect("shrd m64, r64, imm");
    o.check(|a| a.shld(dword_ptr(rsp + 8), ecx, cl)).expect("shld m32, r32, cl");
}
```

`oracle_mode32.rs`: `shrd(eax, ecx, 1u32)`, `shld(eax, ecx, 7u32)`, `shrd(eax, ecx, cl)`, `shrd(dword_ptr(esp + 8), ecx, 3u32)`.

Если `code_asm` требует `u32` для непосредственного счётчика в другой форме (`i32`/`u8`) — подобрать по ошибке компиляции.

- [ ] **Step 2: Прогнать — красные**

- [ ] **Step 3: Реализация**

В `shift.rs`:

```rust
impl super::X86Lifter {
    /// `shrd dst, src, count` / `shld dst, src, count`: сдвиг `dst` с
    /// затягиванием битов из `src`. Счётчик — по маске ширины, как у сдвигов;
    /// ноль после маски — ничего не пишется. `CF` — последний вытолкнутый
    /// бит `dst`; `OF` — только при единице (иначе не пишется); `AF` — не
    /// пишется никогда; `ZF`/`SF`/`PF` — по результату.
    ///
    /// Для 16-битных форм счётчик больше ширины SDM оставляет неопределённым
    /// — результат здесь вычисляется как для маскированного, оракул таких
    /// счётчиков не генерирует.
    pub(super) fn lift_double_shift(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        let dst = read_operand(&mut e, insn, 0, ptr)?;
        let src = read_operand(&mut e, insn, 1, ptr)?;
        if src.size != dst.size {
            return Err(LiftError::Unsupported(format!(
                "{m:?}: ширины операндов {} и {} разошлись",
                dst.size, src.size
            )));
        }
        let raw_count = read_operand(&mut e, insn, 2, ptr)?;
        let count = masked_count(&mut e, raw_count, dst.size);
        let w = u64::from(dst.size) * 8;
        let width = Varnode::constant(w, dst.size);

        // Встречный сдвиг на `w − count`; при `count = 0` это сдвиг на всю
        // ширину — ноль по семантике `IntLeft`/`IntRight`, и результат
        // равен `dst` (он всё равно не пишется: см. `nonzero` ниже).
        let back = e.temp(dst.size);
        e.binary(OpCode::IntSub, back, width, count);
        let own = e.temp(dst.size);
        let borrowed = e.temp(dst.size);
        let cf_bit = e.temp(dst.size);
        match m {
            Mnemonic::Shrd => {
                e.binary(OpCode::IntRight, own, dst, count);
                e.binary(OpCode::IntLeft, borrowed, src, back);
                // Последний вытолкнутый — бит `count − 1` исходного dst.
                let from = e.temp(dst.size);
                e.binary(OpCode::IntSub, from, count, Varnode::constant(1, dst.size));
                e.binary(OpCode::IntRight, cf_bit, dst, from);
            }
            Mnemonic::Shld => {
                e.binary(OpCode::IntLeft, own, dst, count);
                e.binary(OpCode::IntRight, borrowed, src, back);
                // Последний вытолкнутый — бит `w − count` исходного dst.
                e.binary(OpCode::IntRight, cf_bit, dst, back);
            }
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        }
        let result = e.temp(dst.size);
        e.binary(OpCode::IntOr, result, own, borrowed);
        let cf_value = bit_of(&mut e, cf_bit, 0);

        let nonzero = e.temp(1);
        e.binary(OpCode::IntNotEqual, nonzero, count, Varnode::constant(0, dst.size));
        let not_nonzero = e.temp(1);
        e.unary(OpCode::BoolNot, not_nonzero, nonzero);
        let is_one = e.temp(1);
        e.binary(OpCode::IntEqual, is_one, count, Varnode::constant(1, dst.size));
        let not_one = e.temp(1);
        e.unary(OpCode::BoolNot, not_one, is_one);

        mux_flag(&mut e, CF, cf_value, nonzero, CF, not_nonzero);

        // OF при единице — знак изменился: старший бит результата против
        // старшего бита исходного dst, для обоих направлений.
        let msb_res = msb_of(&mut e, result);
        let msb_dst = msb_of(&mut e, dst);
        let of_at_one = e.temp(1);
        e.binary(OpCode::IntXor, of_at_one, msb_res, msb_dst);
        mux_flag(&mut e, OF, of_at_one, is_one, OF, not_one);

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

        // Приёмник при нулевом счётчике получает себя же — наблюдаемо то же,
        // что «не тронут», и даёт `write_operand` применить правило верха.
        let chosen = super::data::select(&mut e, nonzero, result, dst);
        write_operand(&mut e, insn, 0, chosen, ptr, bits)
    }
}
```

`bit_of` — сейчас приватная `fn`; она в этом же файле, доступна. В `mod.rs`: `Mnemonic::Shrd | Mnemonic::Shld => self.lift_double_shift(insn, out)`.

В `undefined_flags`:

```rust
        // «If the count is 1, OF is set if a sign change occurred; otherwise
        // it is undefined. … AF is undefined» (при ненулевом счётчике).
        M::Shrd | M::Shld => {
            if insn.op2_kind() != OpKind::Immediate8 {
                return Flags::OF | Flags::AF;
            }
            let width = match insn.op0_kind() {
                OpKind::Register => insn.op0_register().size(),
                _ => insn.memory_size().size(),
            };
            let mask = if width == 8 { 0x3F } else { 0x1F };
            match insn.immediate8() & mask {
                0 => Flags::empty(),
                1 => Flags::AF,
                _ => Flags::OF | Flags::AF,
            }
        }
```

- [ ] **Step 4: Оракул зелёный; перепись** — `("shrd", |a| a.shrd(eax, ecx, 3u32))`, `("shld", |a| a.shld(eax, ecx, cl))` в общие формы.

- [ ] **Step 5: Перепись образов и коммит** (ожидание: `Shrd_rm32_r32_imm8` −2)

```bash
git commit -m "Lift shrd and shld like the shifts they are, with OF only at one and AF never"
```

---

## Task 7: `pushf*` / `popf*`

**Files:**
- Create: `crates/vect-lift/src/x86/eflags.rs`
- Modify: `crates/vect-lift/src/x86/regfile.rs` (док + `EFLAGS_FIXED`)
- Modify: `crates/vect-lift/src/x86/mod.rs`
- Modify: `crates/vect-lift/tests/oracle/mod.rs` (`IF` в начальных флагах эмулятора)
- Modify: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- Produces: `regfile::EFLAGS_FIXED: u64 = 0x202`; `X86Lifter::lift_pushf`, `lift_popf`.

- [ ] **Step 1: Оракул — `IF` в начальном RFLAGS эмулятора**

В `run_state` и `branch_once`: `engine.reg_write(RemuReg::RFLAGS, st.flags | state::IF);` (в `branch_once` — `RESERVED | IF`, если флаги там задаются). В `state.rs`:

```rust
/// `IF` — бит 9. Пользовательский код видит прерывания включёнными, и
/// `pushf` кладёт на стек единицу в этом бите; эмулятор получает его в
/// начальном RFLAGS, чтобы его слово совпало со словом лифтера. Модель
/// этот бит не хранит — он константа `regfile::EFLAGS_FIXED`.
pub const IF: u64 = 1 << 9;
```

Прогнать `cargo test -p vect-lift` — всё зелёное (никакая инструкция стадии IF не читает).

- [ ] **Step 2: Тесты оракула**

`oracle_mode64.rs`:

```rust
#[test]
fn pushfq_writes_the_modelled_flags_over_the_fixed_word_and_popfq_reads_them_back() {
    // Слово на стеке сравнивается страницей целиком: биты вне модели у
    // обеих сторон одинаковы — `0x202` (бит 1 и IF), потому что эмулятор
    // получает IF в начальном состоянии, а лифтер пишет его константой.
    let mut o = Oracle::new(64);
    o.check(|a| a.pushfq()).expect("pushfq");
    o.check(|a| {
        a.pushfq()?;
        a.pop(rax)
    })
    .expect("pushfq; pop rax");
    // popfq из случайного слова: изменить обязан ровно семь флагов.
    o.check(|a| {
        a.push(rcx)?;
        a.popfq()
    })
    .expect("push rcx; popfq");
    o.check(|a| {
        a.pushfq()?;
        a.popfq()
    })
    .expect("pushfq; popfq round-trip");
    o.check(|a| a.pushfw()).expect("pushf (16)");
    o.check(|a| {
        a.push(cx)?;
        a.popfw()
    })
    .expect("push cx; popf (16)");
}
```

Имена в `code_asm`: `pushfq`/`popfq`, `pushfw`/`popfw` (16-битные), `pushfd`/`popfd` (только 32-битный режим). Если `pushfw` называется иначе — по ошибке компиляции.

`oracle_mode32.rs`:

```rust
#[test]
fn pushfd_and_popfd_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.pushfd()).expect("pushfd");
    o.check(|a| {
        a.pushfd()?;
        a.pop(eax)
    })
    .expect("pushfd; pop eax");
    o.check(|a| {
        a.push(ecx)?;
        a.popfd()
    })
    .expect("push ecx; popfd");
}
```

Если `popfq`/`popfd` у remu64 переписывает и `IF`, и потом это ломает `pushf` в той же сборке — не наш случай: `pushf` в тестах стоит первым.

- [ ] **Step 3: Прогнать — красные**

- [ ] **Step 4: Реализация**

`regfile.rs`, рядом с флагами:

```rust
/// Биты RFLAGS, которые модель не хранит и которые `pushf` кладёт
/// константой: бит 1 (зарезервирован, всегда единица) и `IF` (бит 9;
/// пользовательский код видит прерывания включёнными — измерено на хосте:
/// `pushfq` даёт `0x206` при поднятом PF). `TF`, `IOPL`, `NT`, `RF`, `VM`,
/// `AC`, `VIF`, `VIP`, `ID` — нули: их состояние модель не знает, и
/// `popf` их не читает.
pub const EFLAGS_FIXED: u64 = 0x202;

/// Флаги модели с их битами в RFLAGS — в порядке битов. Общий список для
/// `pushf` и `popf`: два списка разошлись бы.
pub const FLAG_BITS: [(Varnode, u32); 7] =
    [(CF, 0), (PF, 2), (AF, 4), (ZF, 6), (SF, 7), (DF, 10), (OF, 11)];
```

`eflags.rs`:

```rust
//! `pushf`/`pushfd`/`pushfq` и `popf`/`popfd`/`popfq`: слово флагов на стеке.
//!
//! Слово собирается из семи флагов модели поверх `EFLAGS_FIXED`; остальные
//! биты — граница модели, записанная в `regfile`. Ширина и шаг стека — у
//! декодера, как у `push`/`pop`.

use iced_x86::Instruction;
use vect_ir::{Op, OpCode, Varnode};

use super::data::stack_delta;
use super::operand::Emitter;
use super::regfile::{EFLAGS_FIXED, FLAG_BITS};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_pushf(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let sp = Varnode::reg(32, ptr);
        let step = stack_delta(insn)?;
        let width = u16::try_from(step.unsigned_abs()).map_err(|_| {
            LiftError::Unsupported(format!("{:?}: шаг стека не помещается", insn.mnemonic()))
        })?;

        let word = e.temp(width);
        e.unary(OpCode::Copy, word, Varnode::constant(EFLAGS_FIXED, width));
        for (flag, bit) in FLAG_BITS {
            let wide = e.temp(width);
            e.unary(OpCode::IntZExt, wide, flag);
            let placed = e.temp(width);
            e.binary(OpCode::IntLeft, placed, wide, Varnode::constant(u64::from(bit), width));
            e.binary(OpCode::IntOr, word, word, placed);
        }
        let slot = e.temp(ptr);
        e.binary(OpCode::IntSub, sp, sp, Varnode::constant(step.unsigned_abs(), ptr));
        e.unary(OpCode::Copy, slot, sp);
        e.push(Op::new(OpCode::Store, &[slot, word]));
        Ok(())
    }

    pub(super) fn lift_popf(
        &self,
        insn: &Instruction,
        out: &mut vect_ir::FuncIr,
    ) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let sp = Varnode::reg(32, ptr);
        let step = stack_delta(insn)?;
        let width = u16::try_from(step.unsigned_abs()).map_err(|_| {
            LiftError::Unsupported(format!("{:?}: шаг стека не помещается", insn.mnemonic()))
        })?;

        let slot = e.temp(ptr);
        e.unary(OpCode::Copy, slot, sp);
        let word = e.temp(width);
        e.unary(OpCode::Load, word, slot);
        e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), ptr));
        for (flag, bit) in FLAG_BITS {
            let shifted = e.temp(width);
            e.binary(OpCode::IntRight, shifted, word, Varnode::constant(u64::from(bit), width));
            let low = e.temp(1);
            e.binary(OpCode::SubPiece, low, shifted, Varnode::constant(0, 1));
            e.binary(OpCode::IntAnd, flag, low, Varnode::constant(1, 1));
        }
        Ok(())
    }
}
```

`Mnemonic` в `eflags.rs` не нужен — импортировать только `Instruction`. `stack_delta` в `data.rs` уже `pub(super)`. Если `stack_pointer_increment()` для `pushfq` отвечает нулём (проверить) — ширину брать по `Code`: `Pushfq`/`Popfq` 8, `Pushfd`/`Popfd` 4, `Pushfw`/`Popfw` 2, и это записать как находку.

`mod.rs`: `mod eflags;` и ветки `Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => self.lift_pushf(insn, out)`, `Mnemonic::Popf | Mnemonic::Popfd | Mnemonic::Popfq => self.lift_popf(insn, out)`. Из «чего не поднимает» убрать `pushf`/`popf`; в таблицу — строка «Слово флагов | `pushf*`, `popf*` — семь флагов модели поверх `0x202`; биты вне модели константны (`regfile::EFLAGS_FIXED`)».

- [ ] **Step 5: Оракул зелёный; перепись** — 64: `("pushfq", |a| a.pushfq())`, `("popfq", |a| a.popfq())`; 32: `pushfd`/`popfd`; общие: `pushfw`/`popfw`.

- [ ] **Step 6: Коммит** (ожидание: `Pushfd` −5)

```bash
git commit -m "Push and pop the flags the model has, over the word user mode always sees"
```

---

## Task 8: `loop`, `loope`, `loopne`, `jrcxz`, `jecxz`

**Files:**
- Modify: `crates/vect-lift/src/x86/control.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs` (док)
- Modify: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- Consumes: `check_branch(lhs, rhs, build)` — `rhs` попадает в `rcx`.

- [ ] **Step 1: Тесты**

`oracle_mode64.rs`:

```rust
#[test]
fn the_loop_family_decrements_the_counter_and_branches_on_it() {
    let mut o = Oracle::new(64);
    // loop: rcx − 1 ≠ 0. rcx = 1 → не взят; 2 → взят; 0 → взят (оборот).
    assert!(!o.check_branch(5, 1, |a, l| a.loop_(*l)).expect("loop, rcx = 1"));
    assert!(o.check_branch(5, 2, |a, l| a.loop_(*l)).expect("loop, rcx = 2"));
    assert!(o.check_branch(5, 0, |a, l| a.loop_(*l)).expect("loop, rcx = 0"));
    // loope: и ZF. cmp rax, rcx перед переходом — ZF от пары.
    assert!(o.check_branch(5, 5, |a, l| a.loope(*l)).expect("loope, equal"));
    assert!(!o.check_branch(3, 5, |a, l| a.loope(*l)).expect("loope, not equal"));
    assert!(!o.check_branch(1, 1, |a, l| a.loope(*l)).expect("loope, rcx→0"));
    assert!(o.check_branch(3, 5, |a, l| a.loopne(*l)).expect("loopne, not equal"));
    assert!(!o.check_branch(5, 5, |a, l| a.loopne(*l)).expect("loopne, equal"));
    // jrcxz: без декремента.
    assert!(o.check_branch(5, 0, |a, l| a.jrcxz(*l)).expect("jrcxz, 0"));
    assert!(!o.check_branch(5, 1, |a, l| a.jrcxz(*l)).expect("jrcxz, 1"));
    // jecxz в 64-битном режиме смотрит на ecx.
    assert!(o.check_branch(5, 0x1_0000_0000, |a, l| a.jecxz(*l)).expect("jecxz, ecx = 0"));
    // Счётчик после loop — через check: rcx сравнивается регистром.
    o.check(|a| {
        let mut end = a.create_label();
        a.loop_(end)?;
        a.set_label(&mut end)?;
        a.nop()
    })
    .expect("loop decrements rcx");
}
```

Как `check_branch` передаёт метку в `build` — посмотреть существующие тесты `jcc` в `oracle_mode64.rs` (`|a, l| a.jz(*l)` или `a.jz(l.clone())`) и повторить их форму.

`oracle_mode32.rs`:

```rust
#[test]
fn loop_and_jecxz_agree_in_32_bit_mode() {
    // check_branch в 32-битном оракуле нет — исход виден по eax.
    let mut o = Oracle::new(32);
    for n in [0i32, 1, 2] {
        o.check(|a| {
            let mut skip = a.create_label();
            a.mov(ecx, n)?;
            a.loop_(skip)?;
            a.mov(eax, 1i32)?;
            a.set_label(&mut skip)?;
            a.nop()
        })
        .unwrap_or_else(|e| panic!("loop, ecx = {n}: {e:?}"));
        o.check(|a| {
            let mut skip = a.create_label();
            a.mov(ecx, n)?;
            a.jecxz(skip)?;
            a.mov(eax, 1i32)?;
            a.set_label(&mut skip)?;
            a.nop()
        })
        .unwrap_or_else(|e| panic!("jecxz, ecx = {n}: {e:?}"));
    }
}
```

- [ ] **Step 2: Прогнать — красные (`условие в счётчике`)**

- [ ] **Step 3: Реализация в `control.rs`**

Заменить ветку с `Err(… условие в счётчике …)` на:

```rust
            // Семейство `loop`: условие живёт в счётчике, а не во флагах —
            // но `CBranch` принимает любой однобайтовый предикат, и
            // «условие в регистре» не причина отказа, а другая формула.
            // Прежняя редакция отказывала им; отказ, объяснённый неверно,
            // хуже отказа по имени.
            //
            // Ширина счётчика — адресная, и у `loop` мнемоника одна на обе:
            // префикс размера адреса меняет `rcx` на `ecx`, и различает их
            // только `Code` (`Loop_rel8_64_RCX` против `Loop_rel8_64_ECX`).
            // Отсюда `counter_of` — по коду, не по режиму.
            Mnemonic::Loop
            | Mnemonic::Loope
            | Mnemonic::Loopne
            | Mnemonic::Jcxz
            | Mnemonic::Jecxz
            | Mnemonic::Jrcxz => {
                let cx = counter_of(insn)?;
                let m = insn.mnemonic();
                let cond = e.temp(1);
                if matches!(m, Mnemonic::Jcxz | Mnemonic::Jecxz | Mnemonic::Jrcxz) {
                    e.binary(OpCode::IntEqual, cond, cx, Varnode::constant(0, cx.size));
                } else {
                    e.binary(OpCode::IntSub, cx, cx, Varnode::constant(1, cx.size));
                    let nonzero = e.temp(1);
                    e.binary(OpCode::IntNotEqual, nonzero, cx, Varnode::constant(0, cx.size));
                    match m {
                        Mnemonic::Loope => e.binary(OpCode::BoolAnd, cond, nonzero, ZF),
                        Mnemonic::Loopne => {
                            let nz = e.temp(1);
                            e.unary(OpCode::BoolNot, nz, ZF);
                            e.binary(OpCode::BoolAnd, cond, nonzero, nz);
                        }
                        _ => e.unary(OpCode::Copy, cond, nonzero),
                    }
                }
                let target = Varnode::constant(insn.near_branch_target(), 8);
                e.push(Op::new(OpCode::CBranch, &[target, cond]));
                Ok(())
            }
```

Помощник:

```rust
/// Счётчик семейства `loop` — по коду, а не по режиму: префикс размера
/// адреса меняет его с `rcx` на `ecx`, и декодер это уже учёл в имени кода.
fn counter_of(insn: &Instruction) -> Result<Varnode, LiftError> {
    use iced_x86::Code;
    let size: u16 = match insn.code() {
        Code::Loop_rel8_64_RCX
        | Code::Loope_rel8_64_RCX
        | Code::Loopne_rel8_64_RCX
        | Code::Jrcxz_rel8_64 => 8,
        Code::Loop_rel8_64_ECX
        | Code::Loope_rel8_64_ECX
        | Code::Loopne_rel8_64_ECX
        | Code::Loop_rel8_32_ECX
        | Code::Loope_rel8_32_ECX
        | Code::Loopne_rel8_32_ECX
        | Code::Jecxz_rel8_64
        | Code::Jecxz_rel8_32 => 4,
        other => {
            return Err(LiftError::Unsupported(format!("{other:?}: 16-битный счётчик")));
        }
    };
    Ok(Varnode::reg(8, size))
}
```

Точные имена `Code` — сверить с `iced_x86::Code` (`cargo doc` или `grep -o "Loop[a-z]*_rel8_[0-9A-Z_]*" ~/.cargo/registry/src/*/iced-x86-1.21*/src/code.rs | sort -u`). 16-битные счётчики (`Loop_rel8_16_CX`, `Jcxz_rel8_16`) — отказ: они с префиксом `67` в 32-битном режиме и в переписи не встречаются.

Импорт `ZF` в `control.rs` уже есть. В `mod.rs`: строку про `loop` из «чего не поднимает» убрать, в таблицу «Передача управления» добавить «`loop`, `loope`, `loopne`, `jrcxz`, `jecxz` — условие из счётчика, декремент до сравнения».

- [ ] **Step 4: Перепись** — `coverage.rs`: тест `the_loop_family_is_refused_because_its_condition_lives_in_a_register` заменить на

```rust
#[test]
fn the_loop_family_is_lifted_with_the_counter_as_its_condition() {
    use vect_ir::OpCode;
    for (name, code) in [
        ("loop", &[0xE2u8, 0x00][..]),
        ("loope", &[0xE1, 0x00]),
        ("loopne", &[0xE0, 0x00]),
        ("jrcxz", &[0xE3, 0x00]),
    ] {
        let ir = ir_of(code);
        assert!(ir.ops().any(|(_, op)| op.code == OpCode::CBranch), "{name}: нет CBranch");
        assert!(
            ir.ops().any(|(_, op)| op.inputs.iter().any(|v| v.space == vect_ir::Space::Register && v.offset == 8)),
            "{name}: не читает rcx"
        );
    }
}
```

и в `covered(64)`: `add("loop", &|a| { let mut l = a.create_label(); a.loop_(l)?; a.set_label(&mut l)?; a.nop() })` — аналогично `loope`, `loopne`, `jrcxz`; в 32-битном — `loop`, `jecxz`.

- [ ] **Step 5: Коммит**

```bash
git commit -m "Lift the loop family: the condition lives in a register, and a predicate can read a register"
```

---

## Task 9: `INTRINSIC` — `mov r/m, sreg`, `unpck*`, `pextr*`, `pinsr*`

**Files:**
- Modify: `crates/vect-lift/src/x86/intrinsic.rs`
- Modify: `crates/vect-lift/src/x86/mod.rs` (док)
- Modify: `crates/vect-lift/tests/coverage.rs`, `intrinsic_test.rs`

- [ ] **Step 1: Тесты**

В `coverage.rs`, `intrinsics(bits)`: добавить в общие формы

```rust
        ("mov r16, sreg", |a| a.mov(ax, ds)),
        ("mov m16, sreg", |a| a.mov(word_ptr(SP + 8), fs)),   // SP — rsp/esp по режиму, как в соседних строках
        ("mov r32, sreg", |a| a.mov(eax, gs)),
        ("unpckhpd", |a| a.unpckhpd(xmm0, xmm1)),
        ("unpcklpd", |a| a.unpcklpd(xmm0, xmm1)),
        ("unpckhps", |a| a.unpckhps(xmm0, xmm1)),
        ("unpcklps", |a| a.unpcklps(xmm0, xmm1)),
        ("pextrw", |a| a.pextrw(eax, xmm0, 1u32)),
        ("pinsrw", |a| a.pinsrw(xmm0, eax, 1u32)),
```

и в 64-битные `("mov r64, sreg", |a| a.mov(rax, fs))`, `("pextrq", |a| a.pextrq(rax, xmm0, 1u32))`, `("pinsrq", |a| a.pinsrq(xmm0, rax, 1u32))`; общие `pextrb`/`pextrd`/`pinsrb`/`pinsrd` (`eax`).

В `intrinsic_test.rs` — по образцу соседних тестов (посмотреть `cpuid_names_its_inputs_and_writes_all_four_outputs_in_order`):

```rust
#[test]
fn mov_from_a_segment_register_is_an_intrinsic_with_no_inputs_and_the_destination_as_output() {
    // 8c d8 — mov eax, ds (Mov_r32m16_Sreg). Селектор приходит извне модели:
    // входов нет, выход — приёмник, память не тронута.
    let ir = lift(64, &[0x8C, 0xD8]);
    let node = the_intrinsic(&ir);
    assert!(node.inputs.is_empty(), "селектор не читает ничего из модели");
    assert!(node.output.is_some());
    assert!(piece_lands_in(&ir, /* eax */ 0, 4));
}
```

Помощники `lift`, `the_intrinsic`, `piece_lands_in` уже есть в `intrinsic_test.rs`; подогнать сигнатуры под них.

- [ ] **Step 2: Прогнать — красные**

- [ ] **Step 3: Реализация**

В `is_intrinsic`: добавить `| M::Unpckhpd | M::Unpcklpd | M::Unpckhps | M::Unpcklps | M::Pextrb | M::Pextrw | M::Pextrd | M::Pextrq | M::Pinsrb | M::Pinsrw | M::Pinsrd | M::Pinsrq` в упакованные.

`mov r/m, sreg` — не мнемоника `Mov` целиком (та честная), а три кода. В `mod.rs`, диспетчер, **до** ветки `Mnemonic::Mov`:

```rust
        // `mov r/m, sreg` — три кода одной честной мнемоники: селектор в
        // модели не живёт, и значение приходит извне — узел без входов с
        // приёмником-выходом. Отбирается по коду, как строковые `movsd`.
        if matches!(
            insn.code(),
            iced_x86::Code::Mov_rm16_Sreg | iced_x86::Code::Mov_r32m16_Sreg | iced_x86::Code::Mov_r64m16_Sreg
        ) {
            return self.lift_intrinsic(insn, out);
        }
```

В `lift_intrinsic`, в цикле по операндам — сегментный регистр-источник пропускается:

```rust
            // Сегментный регистр: варнода нет, и это не отказ — узел честно
            // не называет вход, которого в модели нет. Только как источник:
            // `mov sreg, r/m16` сюда не попадает (отказ по имени в
            // диспетчере).
            if kind == OpKind::Register && insn.op_register(i).is_segment_register() {
                if writes(info.op_access(i)) {
                    return Err(unsupported_operand(insn, i));
                }
                continue;
            }
```

Ширина приёмника у `Mov_r32m16_Sreg` с регистром — 4 (`op_size` даст 4 для `eax`, 2 для `word ptr`) — как у процессора: в регистр пишется расширенный селектор.

- [ ] **Step 4: Перепись образов и коммит** (ожидание: `Mov_rm16_Sreg` −30, `Unpckhpd`/`Pextrw` −2; отказов на пяти образах — 0)

```bash
git commit -m "Name what the model cannot compute: segment selectors and the last two SSE forms become intrinsics"
```

---

## Task 10: remu64 — `execute_xadd` по SDM, и оракул на `xadd r, r`

**Files:**
- Modify: `../remu64/remu64/src/engine/instructions/misc.rs` (`execute_xadd`)
- Modify: `../remu64/remu64/tests/xadd_flags_test.rs`
- Modify: `crates/vect-lift/tests/oracle_mode64.rs` (прямой оракул на `xadd rax, rax`)

- [ ] **Step 1: Тест в remu64**

В `../remu64/remu64/tests/xadd_flags_test.rs` добавить (по образцу `flags_after` в том же файле):

```rust
#[test]
fn xadd_on_one_register_doubles_it_because_src_is_written_first() {
    // SDM: TEMP ← SRC + DEST; SRC ← DEST; DEST ← TEMP. На одном регистре
    // последней пишется сумма. Измерено на хосте: `xadd rax, rax` при 3 → 6.
    // Прежняя редакция писала DEST, потом SRC, и получала 3.
    let (rcx, _, _) = flags_after(&[0x48, 0x0F, 0xC1, 0xC9], 3, 0); // xadd rcx, rcx
    assert_eq!(rcx, 6);
}
```

Подогнать под сигнатуру `flags_after` (она принимает код и значения `ECX`/`EDX`; если она пишет `ecx` и `edx` раздельно — использовать `xadd ecx, ecx` = `0F C1 C9` и ожидать удвоение 32-битного значения).

- [ ] **Step 2: Прогнать — красный** (`cd ../remu64 && cargo test -p remu64 --test xadd_flags_test`)

- [ ] **Step 3: Исправить порядок**

```rust
        let sum = dest_value.wrapping_add(src_value);
        // SDM: SRC ← DEST first, DEST ← TEMP last, so `xadd r, r` on one
        // register ends with the sum, not the old value.
        self.write_operand(inst, 1, dest_value)?;
        self.write_operand(inst, 0, sum)?;
```

- [ ] **Step 4: remu64 зелёный; коммит там**

```bash
cd ../remu64 && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p remu64
git add remu64/src/engine/instructions/misc.rs remu64/tests/xadd_flags_test.rs
git commit -m "xadd writes SRC before DEST, as the manual orders it, so one register ends with the sum"
```

(В `../remu64` действуют его собственные правила коммитов — прочитать его `CLAUDE.md` перед коммитом.)

- [ ] **Step 5: VectRE — прямой оракул**

В `oracle_mode64.rs` найти тест, прибивающий `xadd rax, rax` измеренным значением (grep `xadd` + «хост»/`host`), и добавить рядом (не удаляя интерпретаторный тест — он документирует, откуда взялось число):

```rust
#[test]
fn xadd_on_one_register_agrees_with_the_corrected_emulator() {
    // remu64 исправлен в A2c (порядок SRC → DEST); до этого форма
    // проверялась только интерпретаторным тестом с измеренным на хосте
    // значением.
    let mut o = Oracle::new(64);
    o.check(|a| a.xadd(rax, rax)).expect("xadd rax, rax");
    o.check(|a| a.xadd(ecx, ecx)).expect("xadd ecx, ecx");
}
```

- [ ] **Step 6: Коммит в VectRE**

```bash
cargo test --workspace
git add crates/vect-lift/tests/oracle_mode64.rs docs/superpowers/journals/2026-09-11-stage-a2c-journal.md
git commit -m "Ask the oracle about xadd on one register, now that the emulator answers correctly"
```

---

## Task 11: Закрытие стадии — ворота «отказов 0», документация, журнал

**Files:**
- Modify: `crates/vect-cli/tests/census_test.rs`
- Modify: `crates/vect-cli/src/census.rs` или `main.rs` (печать «отказов 0» — проверить, что пустая таблица не паникует и не печатает мусор)
- Modify: `crates/vect-lift/src/x86/mod.rs` (док-комментарий `X86Lifter`)
- Modify: `docs/superpowers/plans/2026-09-11-stage-a2c-zero-refusals.md` (раздел «Что даёт A2c и чего в нём нет»)
- Modify: `docs/superpowers/journals/2026-09-11-stage-a2c-journal.md`

- [ ] **Step 1: Ворота**

В `census_test.rs`:

```rust
/// Ворота стадии A2c: ни одного отказа. Ворота 99% остаются — они
/// перекрываются, а не отменяются.
#[test]
fn the_stage_gate_is_zero_refusals_on_every_sample() {
    let mut any = false;
    for path in SAMPLES {
        let Some(c) = take(path) else { continue };
        any = true;
        assert_eq!(
            c.refused,
            0,
            "{path}: {} отказов; первые: {:?}",
            c.refused,
            c.refusals().into_iter().take(10).collect::<Vec<_>>()
        );
        eprintln!(
            "{path}: отказов 0, INTRINSIC {:.2}%",
            100.0 * c.intrinsic_share()
        );
    }
    assert!(any, "ни одного образа на хосте");
}
```

- [ ] **Step 2: Прогнать — зелёный** (`cargo test -p vect-cli --test census_test`). Если красный — оставшийся отказ идёт в журнал и в план как новая задача перед этой; стадия не закрывается с `#[ignore]`.

- [ ] **Step 3: `census` с нулём отказов**

```
cargo run -q --release --bin vectre -- census C:\Windows\System32\kernel32.dll
```

Убедиться, что печатается «отказов 0» и таблица отказов пуста без пустого заголовка (или с заголовком и словом «нет» — что уже делает код; посмотреть `main.rs`). Если печать пустой таблицы выглядит как ошибка — поправить.

- [ ] **Step 4: Документация `X86Lifter`**

Раздел «Чего эта стадия не поднимает — и почему» переписать по спеку §2:

```rust
/// ## Чего лифтер не поднимает — и почему
///
/// На пяти образах A2b отказов нет (ворота `the_stage_gate_is_zero_refusals_
/// on_every_sample`). Ниже — то, что отказывает по имени, потому что в
/// переписи не встретилось, и что первым покажет перепись нового образа:
///
/// - `mov sreg, r/m16`, дальние переходы и вызовы: селектор сегмента не
///   моделируется; ноль вхождений.
/// - x87, MMX, AVX/ymm: таких регистров в файле нет; формы `pxor`/`movd`/
///   `movq` с `mm` отказывают на операнде. Ноль вхождений.
/// - `loop`/`jcxz` с 16-битным счётчиком (префикс `67` в 32-битном режиме).
/// - `bswap r16`: SDM оставляет результат неопределённым.
/// - Строковые с префиксом размера адреса или `fs:`/`gs:` на источнике.
/// - `ins`/`outs`, `hlt`, и всё, что не названо выше, — отказ по имени.
```

Обещание «Перепись … сто семьдесят шесть форм в 64-битном и сто шестьдесят шесть в 32-битном» — пересчитать по `covered(64).len()` / `covered(32).len()` и записать новые числа.

- [ ] **Step 5: План — «Что даёт A2c и чего в нём нет»**

Дописать в конец этого плана:

```markdown
## Что даёт A2c и чего в нём нет

**Есть:** отказов 0 на пяти образах (числа `census` — в журнале);
`rep`-строковые как инструкция-цикл с ребром CFG на себя; `Machine::run` с
переходами и топливом; `cmpxchg`/`cmpxchg8b`/`cmpxchg16b`; `shrd`/`shld`;
`pushf*`/`popf*` с названной границей модели; семейство `loop`; сдвиги и
логика по правилу «не обещано — не пишется»; селекторы и `unpck*`/`pextr*`/
`pinsr*` как `INTRINSIC`; remu64 `xadd` по SDM.

**Нет (следующие стадии):** `mov sreg, r/m16`, дальние переходы, x87/MMX/AVX
(ноль вхождений — по переписи новых образов); семантика FP (интринсики —
своя стадия после B); таблицы переходов (анализ значений, A3/B); SSA и
свёртка флагов (A3).
```

- [ ] **Step 6: Журнал** — итоговая таблица `census` по пяти образам, число тестов, находки (remu64: `xadd`; всё, что разошлось с планом), рулинги.

- [ ] **Step 7: Финальные ворота и коммит**

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
git add -A
git commit -m "A2c closes on zero: no refusals on five images, printed by the command that counts them"
```

---

## Самопроверка плана по спеку

| Спек | Задача |
|---|---|
| §4 `Machine::run`, `Stop`, `fuel`, оракул через `run` | 1 |
| §5.1 `rep` — `vect-disasm` `CondJump` в себя | 2 |
| §5.1 `rep` — лифтер, оракул с формированием `rcx`, три мутации | 3 |
| §5.2 `cmpxchg`, `cmpxchg8b/16b` | 4 |
| §5.5 долг A2 по флагам, порядок «сначала расхождение» | 5 |
| §5.4 `shrd`/`shld` | 6 |
| §5.3 `pushf*`/`popf*`, `IF` в оракуле, `EFLAGS_FIXED` | 7 |
| §5.6 `loop`-семейство | 8 |
| §5.7 `mov r/m, sreg`, `unpck*`/`pextr*`/`pinsr*` | 9 |
| §5.8 remu64 `execute_xadd` | 10 |
| §6 ворота «отказов 0», документация, журнал | 11 |
| §7 перепись новых мнемоник в обоих режимах | 3–9 |

Три мутации `rep` из спека §5.1 (без декремента, без проверки счётчика, перевёрнутое условие `repe`) закрыты структурным тестом формы IR в задаче 3 плюс оракулом на состояниях с `rcx = 0` и однородной страницей; мутация IR в харнессе оракула не поддерживается, и заводить её ради одного семейства — второй харнесс.

## Что даёт A2c и чего в нём нет

**Есть:** отказов 0 на пяти образах — `census` печатает «отказов 0» на
каждом (числа — в журнале: `notepad.exe` 64-бит 37 440 инструкций,
`kernel32.dll` 125 599, `wintrust.dll` 64-бит 87 605, `wintrust.dll`
32-бит 68 577, `notepad.exe` 32-бит 26 170, все — 100.00% поднято);
`rep`-строковые как инструкция-цикл с ребром CFG на себя; `Machine::run` с
переходами и топливом; `cmpxchg`/`cmpxchg8b`/`cmpxchg16b`; `shrd`/`shld`;
`pushf*`/`popf*` с названной границей модели; семейство `loop`; сдвиги и
логика по правилу «не обещано — не пишется»; селекторы и `unpck*`/`pextr*`/
`pinsr*` как `INTRINSIC`; remu64 `xadd` по SDM (`b26880b`) и попутно
исправленный `shrd`/`OF` (`ae06a7e`). 283 теста зелёных в
`cargo test --workspace` (число — после финальной правки ревью, добавившей
тест на отказ `loop`/`jcxz` с 16-битным счётчиком). Оба коммита remu64 — локальные в `../remu64` на
`main`, не запушены; пуш — решение пользователя, не этой сессии (ruling
R7), а до него оракул стадии требует клона `../remu64` не раньше
`b26880b`.

**Нет (следующие стадии):** `mov sreg, r/m16`, дальние переходы, x87/MMX/AVX
(ноль вхождений — по переписи новых образов); семантика FP (интринсики —
своя стадия после B); таблицы переходов (анализ значений, A3/B); SSA и
свёртка флагов (A3).
