# Стадия A2b: добор покрытия лифтера — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Поднять лифтер x86 с 95–97% до ≥ 99% инструкций на пяти реальных образах, так, чтобы каждая поднятая инструкция либо была проверена оракулом на 32 начальных состояниях, либо явно стояла в VIR как `INTRINSIC`, — и чтобы число это печатала команда `vectre census`.

**Architecture:** Сначала строже оракул (множество состояний), затем метрика (`census`), затем фундамент интерпретатора (`u128`, `PIECE`, деление), и только потом семейства инструкций в порядке «дёшево и часто → дорого», каждое под оракулом. `INTRINSIC` — последним, с идентичностью по `iced::Code`, чтобы после слияния remu64 интерпретатор мог передавать его движку.

**Tech Stack:** Rust stable 1.98, edition 2024 · `iced-x86 1.21` · `remu64` (path, dev-only) · `smallvec` · `rustc-hash` · `thiserror` · `clap`

**Spec:** `docs/superpowers/specs/2026-09-11-stage-a2b-coverage-design.md`

**Предшественник:** `docs/superpowers/plans/2026-09-11-stage-a2-vir-lifter-oracle.md` (A2, слита в `master`), журнал `docs/superpowers/journals/2026-09-11-stage-a2-journal.md`.

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`. Никаких `#![feature]`.
- **`vect-ir` не знает, что существует x86.** `IntrinsicId` — непрозрачный `u32`; имя ему даёт `vect-lift`.
- **`iced-x86` строго `1.21`** — тот же, что в remu64.
- **Ни одного `+` на адресах** из файла — `checked_add`/`saturating_add`.
- **Флаги — явные присваивания.** Недоопределённые архитектурой флаги лифтер **не трогает**, оракул их для этих `Code` **не сравнивает** (список в `oracle/mod.rs`, со ссылкой на манул).
- **Оракул — ворота, а не отчёт.** Расхождение с remu64 — дефект лифтера, пока не доказано обратное. Подгонять ожидание под вывод запрещено.
- **Отказ вместо догадки.** Всё, что не выражается честно (rep-строковые), остаётся `Unsupported`.
- **Каждая задача заканчивается зелёными `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`.**
- **Код в этом плане — справочный, а не эталонный.** Журнал A2 насчитал восемнадцать дефектов в справочном коде плана A2. Судья — оракул и тест, не план. Если код плана и оракул расходятся, прав оракул; расхождение записывается в журнал стадии.

## Порядок и измерение

Каждая задача, добавляющая инструкции, начинается и заканчивается прогоном
`cargo run -q -- census C:\Windows\System32\kernel32.dll` (и остальных четырёх образов),
и число «до → после» записывается в сообщение коммита. Стадия закрыта, когда тест
`the_stage_gate_is_99_percent_on_every_sample` в `vect-cli/tests/census_test.rs` снят с `#[ignore]` и зелёный.

Образы: `C:\Windows\System32\notepad.exe`, `C:\Windows\System32\kernel32.dll`,
`C:\Windows\System32\wintrust.dll`, `C:\Windows\SysWOW64\wintrust.dll`, `C:\Windows\SysWOW64\notepad.exe`.

## Структура файлов

| Файл | Ответственность | Задача |
|---|---|---|
| `crates/vect-lift/tests/oracle/state.rs` | **Создать.** Генератор начальных состояний: граничные + xorshift. | 1 |
| `crates/vect-lift/tests/oracle/mod.rs` | Прогон на `STATES` состояниях, флаги и память из состояния, исключения по `Code`, сравнение xmm. | 1, 5, 9, 10 |
| `crates/vect-cli/src/census.rs` | **Создать.** Перепись по всем блокам всех функций, таблица по `Code`. | 2 |
| `crates/vect-cli/src/main.rs` | Подкоманда `census`; `vir` печатает имя интринсика. | 2, 12 |
| `crates/vect-cli/tests/census_test.rs` | **Создать.** Ворота 99% (сначала `#[ignore]`). | 2, 13 |
| `crates/vect-ir/src/op.rs` | `Piece`, `IntDiv/IntSDiv/IntRem/IntSRem`, `Intrinsic(IntrinsicId)`. | 3, 12 |
| `crates/vect-vir-interp/src/eval.rs`, `lib.rs` | `u128`, `Piece`, деление, `DivideByZero`. | 3 |
| `crates/vect-lift/src/x86/regfile.rs` | `DF`, `FS_BASE`, `GS_BASE`, xmm, `REG_FILE_BYTES = 512`. | 9, 10, 11 |
| `crates/vect-lift/src/x86/mod.rs` | Диспетчер: новые ветки `match`. | 4–12 |
| `crates/vect-lift/src/x86/data.rs` | `leave`, `xchg`, `xadd`, `bswap`, `cdq`-семейство. | 4 |
| `crates/vect-lift/src/x86/mul.rs` | **Создать.** `imul`, `mul`, `div`, `idiv`. | 5 |
| `crates/vect-lift/src/x86/alu.rs` | `adc`, `sbb`. | 6 |
| `crates/vect-lift/src/x86/shift.rs` | `rol/ror/rcl/rcr`; `mux_flag`, `msb_of` становятся `pub(super)`. | 7 |
| `crates/vect-lift/src/x86/control.rs` | `condition` становится `pub(super)`; `cmovcc`, `setcc` — в `data.rs`. | 8 |
| `crates/vect-lift/src/x86/sse.rs` | **Создать.** Пересылки и побитовые на xmm. | 9 |
| `crates/vect-lift/src/x86/operand.rs` | Сегментная база в `effective_address`; `write_operand` для xmm. | 9, 10 |
| `crates/vect-lift/src/x86/bits.rs` | **Создать.** `bt/bts/btr/btc`. | 11 |
| `crates/vect-lift/src/x86/string.rs` | **Создать.** Одиночные `stos/movs/lods/scas/cmps`. | 11 |
| `crates/vect-lift/src/x86/intrinsic.rs` | **Создать.** Таблица `Code → (входы, выходы)`, `intrinsic_name`. | 12 |
| `crates/vect-lift/tests/oracle_mode64.rs`, `oracle_mode32.rs` | Тесты каждого семейства в обоих режимах. | 4–11 |
| `crates/vect-lift/tests/coverage.rs` | Перепись расширяется на каждое семейство; интринсики — отдельно. | 4–13 |

---

## Task 1: Оракул — множество начальных состояний

**Files:**
- Create: `crates/vect-lift/tests/oracle/state.rs`
- Modify: `crates/vect-lift/tests/oracle/mod.rs`
- Test: `crates/vect-lift/tests/oracle_mode64.rs` (новые тесты в конце файла)

**Interfaces:**
- Produces: `oracle::state::{State, states, STATES}`; `Oracle::check` и `check_branch` прежней сигнатуры, но гоняющие все состояния; `Divergence` получает поле `state: usize`.
- Consumes: `remu64::Engine::reg_write(Register::RFLAGS, u64)`, `remu64::Flags` (`CF=1<<0, PF=1<<2, AF=1<<4, ZF=1<<6, SF=1<<7, DF=1<<10, OF=1<<11`; бит 1 всегда установлен).

- [ ] **Step 1: Написать генератор состояний**

`crates/vect-lift/tests/oracle/state.rs`:

```rust
//! Начальные состояния оракула.
//!
//! Одно состояние ловит неверную семантику; верную на этом состоянии и
//! неверную на другом оно не ловит — `sbb` при CF = 1, `ror` на ноль,
//! `imul` за границей ширины. Поэтому состояний много, и они
//! детерминированы: упавший номер воспроизводится без генератора.

/// Сколько состояний прогоняет каждая проверка.
pub const STATES: usize = 32;
/// Размер страницы данных — тот же, что `PAGE` в `mod.rs`.
pub const PAGE: usize = 0x1000;

/// Биты RFLAGS, которые оракул задаёт и сравнивает.
pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const DF: u64 = 1 << 10;
pub const OF: u64 = 1 << 11;
/// Бит 1 RFLAGS зарезервирован и всегда установлен.
pub const RESERVED: u64 = 1 << 1;

#[derive(Clone, Debug)]
pub struct State {
    /// Шестнадцать общих регистров в порядке нашего регистрового файла
    /// (`rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15`). `rsp` заменяется
    /// харнессом на адрес внутри страницы — случайный стек законным не бывает.
    pub gp: [u64; 16],
    /// Начальные флаги — только биты из списка выше плюс `RESERVED`.
    pub flags: u64,
    /// Содержимое страницы данных.
    pub page: Vec<u8>,
    /// Шестнадцать xmm. До задачи 9 — нули; заведены сейчас, чтобы форма
    /// состояния не менялась посреди стадии.
    pub xmm: [u128; 16],
}

/// xorshift64* — детерминированный, без зависимостей, достаточно хороший
/// для перебора состояний. Не для криптографии.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Значение с перекосом к интересным: четверть — малые (0..16), четверть
    /// — у границ ширины, половина — равномерные.
    pub fn value(&mut self) -> u64 {
        match self.next_u64() % 4 {
            0 => self.next_u64() % 16,
            1 => {
                const EDGES: [u64; 12] = [
                    0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFF_FFFF, 0x8000_0000,
                    0xFFFF_FFFF, 0x8000_0000_0000_0000,
                ];
                let e = EDGES[(self.next_u64() % EDGES.len() as u64) as usize];
                if self.next_u64() % 2 == 0 { e } else { e.wrapping_sub(1) }
            }
            _ => self.next_u64(),
        }
    }
}

/// Узор A2: каждый байт различим, так что перепутанная ширина видна в разнице.
pub fn seed(i: usize) -> u64 {
    0x0102_0304_0506_0700u64.wrapping_add((i as u64) << 4).rotate_left((i as u32) % 17)
}

fn page_from(rng: &mut Rng) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    for chunk in page.chunks_mut(8) {
        let v = rng.next_u64().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    page
}

/// Все состояния: восемь граничных, затем случайные до `STATES`.
///
/// Порядок фиксирован, и номер состояния в сообщении о расхождении — это
/// индекс здесь.
pub fn states() -> Vec<State> {
    let mut out = Vec::with_capacity(STATES);
    let zero_page = vec![0u8; PAGE];
    let mut boundary = |gp: [u64; 16], flags: u64, page: Vec<u8>| {
        out.push(State { gp, flags: flags | RESERVED, page, xmm: [0; 16] });
    };

    // 0: узор A2 — ровно то состояние, на котором стадия A2 проверялась.
    let mut a2 = [0u64; 16];
    for (i, r) in a2.iter_mut().enumerate() {
        *r = seed(i);
    }
    boundary(a2, 0, zero_page.clone());
    // 1: нули.
    boundary([0; 16], 0, zero_page.clone());
    // 2: все единицы.
    boundary([u64::MAX; 16], 0, vec![0xFF; PAGE]);
    // 3: знаковая граница сверху.
    boundary([0x8000_0000_0000_0000; 16], 0, zero_page.clone());
    // 4: знаковая граница снизу.
    boundary([0x7FFF_FFFF_FFFF_FFFF; 16], 0, zero_page.clone());
    // 5: чередование.
    let mut alt = [0u64; 16];
    for (i, r) in alt.iter_mut().enumerate() {
        *r = if i % 2 == 0 { 0xAAAA_AAAA_AAAA_AAAA } else { 0x5555_5555_5555_5555 };
    }
    boundary(alt, 0, zero_page.clone());
    // 6: нули при CF = 1 — то, что ловит adc/sbb/rcl без единой ненулевой
    // величины в регистрах.
    boundary([0; 16], CF, zero_page.clone());
    // 7: все флаги подняты, DF в том числе.
    boundary([1; 16], CF | PF | AF | ZF | SF | DF | OF, zero_page);

    let mut rng = Rng::new(0xA2B0_2026_0911);
    while out.len() < STATES {
        let mut gp = [0u64; 16];
        for r in gp.iter_mut() {
            *r = rng.value();
        }
        let bits = rng.next_u64();
        let mut flags = RESERVED;
        for (i, bit) in [CF, PF, AF, ZF, SF, DF, OF].iter().enumerate() {
            if bits & (1 << i) != 0 {
                flags |= bit;
            }
        }
        let page = page_from(&mut rng);
        out.push(State { gp, flags, page, xmm: [0; 16] });
    }
    out
}

#[test]
fn states_are_deterministic_and_the_count_is_the_constant() {
    let a = states();
    let b = states();
    assert_eq!(a.len(), STATES);
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(x.gp, y.gp);
        assert_eq!(x.flags, y.flags);
        assert_eq!(x.page, y.page);
    }
}

#[test]
fn boundary_states_cover_zero_all_ones_and_carry_set() {
    let s = states();
    assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == 0) && x.flags & CF == 0));
    assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == u64::MAX)));
    assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == 0) && x.flags & CF != 0));
}
```

- [ ] **Step 2: Переписать `Oracle::run` на цикл по состояниям**

В `crates/vect-lift/tests/oracle/mod.rs`:

1. Добавить `pub mod state;` и `use state::{State, states, STATES};`. Удалить локальные `fn seed` и `const PAGE` (взять из `state`).
2. `Divergence` получает `pub state: usize`; `Display` печатает
   `"{what} (состояние #{state}): эмулятор {emulated:#x}, лифтер {lifted:#x}"`.
3. `run` разбивается: `run` собирает код и вызывает `run_state(&code, sabotage, i, &st)` для каждого `(i, st)` из `states().iter().enumerate()`, возвращая первую ошибку. Тело `run_state` — прежний `run` со следующими заменами:

```rust
// remu64: регистры, флаги, память — из состояния.
for (i, (_, remu, _)) in GP.iter().enumerate() {
    engine.reg_write(*remu, st.gp[i]);
}
engine.reg_write(RemuReg::RSP, DATA + 0x800);
engine.reg_write(RemuReg::RFLAGS, st.flags);
engine.memory.write(DATA, &st.page).map_err(|e| OracleError::Emulate(e.to_string()))?;

// Интерпретатор: то же самое.
for (i, (offset, _, _)) in GP.iter().enumerate() {
    machine.write(&Varnode::reg(*offset, 8), st.gp[i]).map_err(interp)?;
}
machine.write(&Varnode::reg(32, 8), DATA + 0x800).map_err(interp)?;
for (vn, bit) in [
    (regfile::CF, state::CF), (regfile::PF, state::PF), (regfile::AF, state::AF),
    (regfile::ZF, state::ZF), (regfile::SF, state::SF), (regfile::OF, state::OF),
] {
    machine.write(&vn, u64::from(st.flags & bit != 0)).map_err(interp)?;
}
for (i, byte) in st.page.iter().enumerate() {
    machine.write(&Varnode::ram(DATA + i as u64, 1), u64::from(*byte)).map_err(interp)?;
}
```

где `fn interp(e: vect_vir_interp::InterpError) -> OracleError { OracleError::Interpret(e.to_string()) }` — заведите её, чтобы не повторять `map_err` двадцать раз. Все `Divergence { .. }` получают `state: index`.

`DF` в интерпретатор пишется начиная с задачи 11 (до неё варнода `DF` нет); до тех пор тесты не зависят от DF.

4. `check_branch`: пары `(lhs, rhs)` из аргументов остаются; вдобавок для каждого состояния `st` гоняется пара `(st.gp[0], st.gp[1])`. Сигнатура не меняется. Возвращаемое `bool` — «взят хотя бы на одной паре» **и** «не взят хотя бы на одной»? Нет: контракт прежний — результат для пары из аргументов; сгенерированные пары только сравниваются на расхождение. Реализация: вынести тело в `fn branch_once(&mut self, lhs, rhs, code: &[u8]) -> Result<bool, OracleError>`, собрать код один раз с `lhs/rhs` как `mov`-непосредственными... — **нет**, `lhs/rhs` вшиты в код через `mov rax, imm`. Поэтому сборка делается заново на каждую пару: `build` — `FnOnce`; сделать её `Fn` для этого метода (`impl Fn(&mut CodeAssembler, &mut CodeLabel) -> Result<(), IcedError>`). Оба существующих вызова передают замыкания без захвата по значению, `Fn` для них компилируется.

- [ ] **Step 3: Прогнать всю сюиту A2 на новых состояниях**

Run: `cargo test -p vect-lift`
Expected: **возможны падения** — это находки. Каждое падение: записать в журнал стадии (`docs/superpowers/journals/2026-09-11-stage-a2b-journal.md`, создать) номер состояния и инструкцию; починить лифтер (не тест, не генератор); добавить именной регресс-тест с этим состоянием, если дефект не воспроизводится состоянием #0. Если падений нет — записать в журнал «шаг 1: 139 тестов × 32 состояния, расхождений нет».

- [ ] **Step 4: Тест, что ворота могут упасть на неглавном состоянии**

В `oracle_mode64.rs`:

```rust
#[test]
fn a_divergence_on_a_later_state_is_reported_with_its_number() {
    // Испорченный подъём ломается на состоянии #0, поэтому проверяем
    // не его, а то, что номер состояния доезжает до сообщения.
    let mut o = Oracle::new(64);
    let err = o.check_against_wrong_lift(|a| a.mov(rbx, rax)).unwrap_err();
    let text = format!("{err:?}");
    assert!(text.contains("состояние #"), "{text}");
}

#[test]
fn initial_flags_reach_both_sides() {
    // `nop` ничего не меняет, и сравнение флагов после него проверяет
    // ровно одно: обе стороны получили из состояния одни и те же начальные
    // флаги. Состояние #7 поднимает все семь — если оракул записал их в
    // эмулятор и забыл в интерпретатор, здесь разойдётся всё сразу.
    let mut o = Oracle::new(64);
    o.check(|a| a.nop()).expect("nop на всех состояниях");
}
```

Run: `cargo test -p vect-lift --test oracle_mode64`
Expected: PASS.

- [ ] **Step 5: fmt, clippy, коммит**

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings
git add crates/vect-lift/tests docs/superpowers/journals
git commit -m "oracle: thirty-two initial states, because one cannot see a carry"
```

---

## Task 2: `vectre census` — метрика стадии

**Files:**
- Create: `crates/vect-cli/src/census.rs`
- Modify: `crates/vect-cli/src/main.rs`
- Create: `crates/vect-cli/tests/census_test.rs`

**Interfaces:**
- Produces: `census::Census { functions, blocks, insns, lifted, intrinsic, refused, by_code: BTreeMap<iced_x86::Code, Tally> }`, `census::take(image: &Image, dis: &Disassembler, lifter: &X86Lifter, seeds, bounds) -> Census`, `Census::lifted_share() -> f64` (честно + intrinsic, от 0 до 1).
- Consumes: `X86Lifter::lift_bytes`, `recover_cfg`, `discover_functions` — как в `vir`.
- До задачи 12 поле `intrinsic` всегда 0: `Op` ещё не умеет отличить интринсик. Задача 12 включает подсчёт.

- [ ] **Step 1: Модуль переписи**

`crates/vect-cli/src/census.rs`:

```rust
//! Перепись покрытия лифтера по всему образу.
//!
//! По всем блокам всех найденных функций, а не по входным: выборка по
//! прологам в конце A2 завысила долю SSE вдвое и не заметила `leave`.
//! Таблица — по `iced::Code`, а не по мнемонике: `imul r32, r/m32, imm8` и
//! `imul r/m32` — разные работы, и мнемоника их склеивает.

use std::collections::{BTreeMap, HashSet};

use iced_x86::{Code, Decoder, DecoderOptions, Instruction};
use vect_analysis::{discover_functions, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

#[derive(Default, Debug, Clone, Copy)]
pub struct Tally {
    pub seen: usize,
    pub refused: usize,
    pub intrinsic: usize,
}

#[derive(Default, Debug)]
pub struct Census {
    pub functions: usize,
    pub blocks: usize,
    pub insns: usize,
    pub lifted: usize,
    pub intrinsic: usize,
    pub refused: usize,
    pub by_code: BTreeMap<Code, Tally>,
}

impl Census {
    /// Доля поднятого — честно и как интринсик вместе. Ноль на пустом образе.
    pub fn lifted_share(&self) -> f64 {
        if self.insns == 0 {
            return 0.0;
        }
        (self.lifted + self.intrinsic) as f64 / self.insns as f64
    }

    pub fn intrinsic_share(&self) -> f64 {
        if self.insns == 0 { 0.0 } else { self.intrinsic as f64 / self.insns as f64 }
    }

    /// Строки таблицы, по убыванию отказов, затем по имени.
    pub fn refusals(&self) -> Vec<(Code, Tally)> {
        let mut v: Vec<_> =
            self.by_code.iter().filter(|(_, t)| t.refused > 0).map(|(c, t)| (*c, *t)).collect();
        v.sort_by(|a, b| b.1.refused.cmp(&a.1.refused).then_with(|| a.0.cmp(&b.0)));
        v
    }

    pub fn intrinsics(&self) -> Vec<(Code, Tally)> {
        let mut v: Vec<_> = self
            .by_code
            .iter()
            .filter(|(_, t)| t.intrinsic > 0)
            .map(|(c, t)| (*c, *t))
            .collect();
        v.sort_by(|a, b| b.1.intrinsic.cmp(&a.1.intrinsic).then_with(|| a.0.cmp(&b.0)));
        v
    }
}

/// Снять перепись. `seeds` и `bounds` — как у `discover_functions`.
pub fn take(
    image: &Image,
    dis: &Disassembler,
    lifter: &X86Lifter,
    seeds: &[u64],
    bounds: &[(u64, u64)],
) -> Census {
    let found = discover_functions(image, dis, seeds, bounds);
    let mut census = Census { functions: found.len(), ..Census::default() };
    let mut seen_blocks = HashSet::new();

    for &f in &found {
        let limit = bounds.iter().find(|(b, _)| *b == f).map(|(_, e)| *e);
        let cfg = recover_cfg(image, dis, f, limit);
        for (_, block) in cfg.blocks() {
            // Блок, общий для двух функций, считается один раз: перепись
            // считает инструкции образа, а не пути к ним.
            if !seen_blocks.insert(block.start) {
                continue;
            }
            census.blocks += 1;
            let mut at = block.start;
            while at < block.end {
                let Some(bytes) = image.bytes_at(at, dis.max_insn_len()) else { break };
                let decoded = dis.decode_at(bytes, at);

                // Тот же декодер, что внутри лифтера: `Code` нужен для
                // таблицы, а `Decoded` его не носит.
                let mut decoder = Decoder::with_ip(image.bits(), bytes, at, DecoderOptions::NONE);
                let mut insn = Instruction::default();
                decoder.decode_out(&mut insn);
                let code = insn.code();

                census.insns += 1;
                let tally = census.by_code.entry(code).or_default();
                tally.seen += 1;

                let mut ir = vect_ir::FuncIr::new();
                match lifter.lift_bytes(bytes, at, &mut ir) {
                    Ok(_) if has_intrinsic(&ir) => {
                        census.intrinsic += 1;
                        tally.intrinsic += 1;
                    }
                    Ok(_) => census.lifted += 1,
                    Err(_) => {
                        census.refused += 1;
                        tally.refused += 1;
                    }
                }

                at = decoded.next_addr();
                if at <= decoded.addr {
                    break;
                }
            }
        }
    }
    census
}

/// Есть ли среди операций интринсик. До задачи 12 — всегда `false`:
/// `OpCode::Intrinsic` ещё никем не порождается.
fn has_intrinsic(ir: &vect_ir::FuncIr) -> bool {
    ir.ops().any(|(_, op)| matches!(op.code, vect_ir::OpCode::Intrinsic))
}
```

(В задаче 12 `matches!(op.code, OpCode::Intrinsic)` станет `matches!(op.code, OpCode::Intrinsic(_))`.)

- [ ] **Step 2: Подкоманда**

В `main.rs`: `mod census;`, вариант

```rust
/// Перепись покрытия лифтера по всему образу.
Census {
    path: String,
    /// Сколько строк таблицы печатать.
    #[arg(long, default_value_t = 40)]
    top: usize,
    /// Печатать и таблицу интринсиков.
    #[arg(long)]
    intrinsics: bool,
},
```

и функция:

```rust
fn census(path: &str, top: usize, intrinsics: bool) -> Result<()> {
    let (image, dis, seeds, bounds) = load(path)?;
    let lifter = X86Lifter::new(image.bits());
    let c = census::take(&image, &dis, &lifter, &seeds, &bounds);

    println!(
        "{path}: {}-bit, {} функций, {} блоков, {} инструкций",
        image.bits(), c.functions, c.blocks, c.insns
    );
    println!(
        "  поднято {:.2}% (честно {}, INTRINSIC {} = {:.2}%), отказов {}",
        100.0 * c.lifted_share(), c.lifted, c.intrinsic, 100.0 * c.intrinsic_share(), c.refused
    );
    println!("  отказы по кодировке:");
    for (code, t) in c.refusals().into_iter().take(top) {
        println!("    {:<40} {:>7}  {:>5.2}%", format!("{code:?}"), t.refused,
            100.0 * t.refused as f64 / c.insns as f64);
    }
    if intrinsics {
        println!("  интринсики по кодировке:");
        for (code, t) in c.intrinsics().into_iter().take(top) {
            println!("    {:<40} {:>7}", format!("{code:?}"), t.intrinsic);
        }
    }
    Ok(())
}
```

- [ ] **Step 3: Ворота стадии — тест с `#[ignore]`**

`crates/vect-cli/tests/census_test.rs`:

```rust
//! Ворота стадии A2b: число, а не впечатление.

use std::path::Path;

use vect_disasm::Disassembler;
use vect_image::Image;
use vect_lift::x86::X86Lifter;

#[path = "../src/census.rs"]
mod census;

const SAMPLES: &[&str] = &[
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\SysWOW64\wintrust.dll",
    r"C:\Windows\SysWOW64\notepad.exe",
];

/// Порог стадии. Число, а не слово.
const GATE: f64 = 0.99;

fn take(path: &str) -> Option<census::Census> {
    if !Path::new(path).exists() {
        eprintln!("skipping {path}: not present on this host");
        return None;
    }
    let file = std::fs::read(path).expect("readable");
    let image = Image::open(&file).expect("valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");
    let bounds: Vec<(u64, u64)> = image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    let lifter = X86Lifter::new(image.bits());
    Some(census::take(&image, &dis, &lifter, &seeds, &bounds))
}

#[test]
fn the_census_counts_every_instruction_once() {
    let mut any = false;
    for path in SAMPLES {
        let Some(c) = take(path) else { continue };
        any = true;
        assert_eq!(c.lifted + c.intrinsic + c.refused, c.insns, "{path}");
        assert!(c.insns > 1000, "{path}: {} инструкций — неправдоподобно", c.insns);
    }
    assert!(any, "ни одного образа на хосте");
}

/// Снимается с `#[ignore]` последней задачей стадии.
#[test]
#[ignore = "ворота стадии A2b; снимается задачей 13"]
fn the_stage_gate_is_99_percent_on_every_sample() {
    let mut any = false;
    for path in SAMPLES {
        let Some(c) = take(path) else { continue };
        any = true;
        assert!(
            c.lifted_share() >= GATE,
            "{path}: поднято {:.2}% < {:.0}%; отказы: {:?}",
            100.0 * c.lifted_share(),
            100.0 * GATE,
            c.refusals().into_iter().take(10).collect::<Vec<_>>()
        );
        eprintln!("{path}: {:.2}% поднято, INTRINSIC {:.2}%",
            100.0 * c.lifted_share(), 100.0 * c.intrinsic_share());
    }
    assert!(any, "ни одного образа на хосте");
}
```

`#[path]`-включение модуля — потому что `vect-cli` бинарный крейт без библиотеки; заводить `lib.rs` ради одного модуля — лишнее. Если `census.rs` начнёт зависеть от чего-то ещё из `main.rs`, тогда выделить `lib.rs`.

- [ ] **Step 4: Прогнать**

Run: `cargo test -p vect-cli` — `the_census_counts_every_instruction_once` PASS, ворота ignored.
Run: `cargo run -q -- census C:\Windows\System32\kernel32.dll --top 15` — записать вывод в журнал как «до».

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-cli
git commit -m "vectre census: the stage's number comes from a command, not from a scratch program"
```

---

## Task 3: Интерпретатор — `u128`, `PIECE`, деление

**Files:**
- Modify: `crates/vect-ir/src/op.rs`
- Modify: `crates/vect-vir-interp/src/eval.rs`, `crates/vect-vir-interp/src/lib.rs`
- Test: `crates/vect-vir-interp/tests/wide_test.rs` (создать), `crates/vect-ir/tests/funcir_test.rs`

**Interfaces:**
- Produces: `OpCode::{Piece, IntDiv, IntSDiv, IntRem, IntSRem}`; `Machine::read_wide(&Varnode) -> Result<u128>`, `Machine::write_wide(&Varnode, u128)`; `InterpError::DivideByZero`. `read`/`write` на `u64` сохраняются (для ширин ≤ 8 — тот же результат).
- `Piece`: `out = in0 : in1` (in0 — старшая часть), `out.size == in0.size + in1.size`.

- [ ] **Step 1: Опкоды**

В `op.rs` рядом с `SubPiece`:

```rust
    /// `out = in0:in1` — старшая часть слева. `out.size` равен сумме.
    ///
    /// Нужен там, где инструкция пишет пару регистров как одно число:
    /// `rdx:rax` у `mul` и `div`. Обратная операция — `SubPiece`.
    Piece,
```

и после `IntSRight`:

```rust
    /// Беззнаковое деление. Деление на ноль — ошибка интерпретации, не
    /// значение: у процессора это #DE, и притворяться, что результат есть,
    /// значит согласиться с эмулятором в том, чего он не делал.
    IntDiv,
    IntSDiv,
    IntRem,
    IntSRem,
```

Обновить `ALL` в `funcir_test.rs` и `OPCODE_COUNT`/`index_in_all` (исчерпывающий `match` — компилятор скажет, где).

- [ ] **Step 2: Тест на ширину**

`crates/vect-vir-interp/tests/wide_test.rs`:

```rust
use vect_ir::{Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine};

fn m() -> Machine {
    Machine::new(512)
}

#[test]
fn a_sixteen_byte_register_round_trips() {
    let mut m = m();
    let x = Varnode::reg(256, 16);
    let v = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFFu128;
    m.write_wide(&x, v).unwrap();
    assert_eq!(m.read_wide(&x).unwrap(), v);
    // Младшие восемь байт читаются старым путём.
    assert_eq!(m.read(&Varnode::reg(256, 8)).unwrap(), 0x8899_AABB_CCDD_EEFF);
    // И старшие — как субварнод.
    assert_eq!(m.read(&Varnode::reg(264, 8)).unwrap(), 0x0011_2233_4455_6677);
}

#[test]
fn piece_glues_and_subpiece_cuts() {
    let mut m = m();
    let hi = Varnode::reg(16, 8);
    let lo = Varnode::reg(0, 8);
    m.write(&hi, 0xDEAD).unwrap();
    m.write(&lo, 0xBEEF).unwrap();
    let out = Varnode::temp(0, 16);
    m.step_op(&Op::with_output(OpCode::Piece, out, &[hi, lo])).unwrap();
    assert_eq!(m.read_wide(&out).unwrap(), (0xDEADu128 << 64) | 0xBEEF);
    let back = Varnode::temp(16, 8);
    m.step_op(&Op::with_output(OpCode::SubPiece, back, &[out, Varnode::constant(8, 1)])).unwrap();
    assert_eq!(m.read(&back).unwrap(), 0xDEAD);
}

#[test]
fn wide_multiply_keeps_the_high_half() {
    let mut m = m();
    let a = Varnode::temp(0, 16);
    let b = Varnode::temp(16, 16);
    m.write_wide(&a, u64::MAX as u128).unwrap();
    m.write_wide(&b, u64::MAX as u128).unwrap();
    let out = Varnode::temp(32, 16);
    m.step_op(&Op::with_output(OpCode::IntMult, out, &[a, b])).unwrap();
    assert_eq!(m.read_wide(&out).unwrap(), (u64::MAX as u128) * (u64::MAX as u128));
}

#[test]
fn division_and_remainder_both_signs() {
    let mut m = m();
    let a = Varnode::temp(0, 8);
    let b = Varnode::temp(16, 8);
    m.write(&a, (-7i64) as u64).unwrap();
    m.write(&b, 2).unwrap();
    let q = Varnode::temp(32, 8);
    let r = Varnode::temp(48, 8);
    m.step_op(&Op::with_output(OpCode::IntSDiv, q, &[a, b])).unwrap();
    m.step_op(&Op::with_output(OpCode::IntSRem, r, &[a, b])).unwrap();
    assert_eq!(m.read(&q).unwrap() as i64, -3);
    assert_eq!(m.read(&r).unwrap() as i64, -1);
    m.step_op(&Op::with_output(OpCode::IntDiv, q, &[a, b])).unwrap();
    m.step_op(&Op::with_output(OpCode::IntRem, r, &[a, b])).unwrap();
    assert_eq!(m.read(&q).unwrap(), ((-7i64) as u64) / 2);
    assert_eq!(m.read(&r).unwrap(), 1);
}

#[test]
fn dividing_by_zero_is_an_error_not_a_value() {
    let mut m = m();
    let a = Varnode::temp(0, 8);
    let out = Varnode::temp(16, 8);
    m.write(&a, 5).unwrap();
    let err = m.step_op(&Op::with_output(OpCode::IntDiv, out, &[a, Varnode::constant(0, 8)]));
    assert_eq!(err, Err(InterpError::DivideByZero));
}

#[test]
fn signed_min_over_minus_one_does_not_panic() {
    // i64::MIN / -1 переполняет; у процессора это #DE. Интерпретатор обязан
    // ответить ошибкой, а не упасть в debug и промолчать в release.
    let mut m = m();
    let a = Varnode::temp(0, 8);
    let out = Varnode::temp(16, 8);
    m.write(&a, i64::MIN as u64).unwrap();
    let err = m.step_op(&Op::with_output(OpCode::IntSDiv, out, &[a, Varnode::constant(u64::MAX, 8)]));
    assert_eq!(err, Err(InterpError::DivideByZero));
}

#[test]
fn sign_extension_reaches_sixteen_bytes() {
    let mut m = m();
    let a = Varnode::temp(0, 8);
    m.write(&a, u64::MAX).unwrap();
    let out = Varnode::temp(16, 16);
    m.step_op(&Op::with_output(OpCode::IntSExt, out, &[a])).unwrap();
    assert_eq!(m.read_wide(&out).unwrap(), u128::MAX);
}
```

Run: `cargo test -p vect-vir-interp --test wide_test` — FAIL (нет `read_wide`, `Piece`).

- [ ] **Step 3: `eval` на `u128`**

В `eval.rs`: `mask`, `sign_extend`, `eval` переводятся на `u128`; `size >= 16` — без маски; `sa as i128`. `SubPiece`: `shift >= 128 → 0`. Добавить:

```rust
OpCode::Piece => {
    // in1 — младшая часть, её ширина задаёт сдвиг старшей.
    let lo_bits = u32::from(in1_size) * 8;
    if lo_bits >= 128 { mask(b, in1_size) } else { (a << lo_bits) | mask(b, in1_size) }
}
OpCode::IntDiv | OpCode::IntRem | OpCode::IntSDiv | OpCode::IntSRem => {
    // Ноль и переполнение (MIN / -1) — не значения. Сообщается вызывающему
    // через `None`? Нет: `None` значит «не вычисляется»; ошибка деления —
    // отдельный исход, см. `Machine::step_op`.
    unreachable!("деление обрабатывается в Machine::step_op")
}
```

`eval` получает `in1_size: u16` (ширина второго входа) — нужна `Piece`. Обновить единственного вызывающего в `lib.rs`.

- [ ] **Step 4: `Machine`**

- `temps: FxHashMap<u64, u128>`.
- `read_wide`/`write_wide` — прежние `read`/`write`, но на `u128` и до 16 байт (регистры — байтовый слайс до 16; RAM — цикл до 16; константа — `mask(u128::from(offset), size)`).
- `read(vn) -> u64` = `read_wide(vn).map(|v| v as u64)`; `write(vn, v: u64)` = `write_wide(vn, u128::from(v))`.
- `step_op`: перед `code =>` веткой:

```rust
OpCode::IntDiv | OpCode::IntRem | OpCode::IntSDiv | OpCode::IntSRem => {
    self.arity(op, 2)?;
    let out = op.output.ok_or(InterpError::MissingOutput(op.code))?;
    let size = op.inputs[0].size;
    let a = self.read_wide(&op.inputs[0])?;
    let b = self.read_wide(&op.inputs[1])?;
    let value = divide(op.code, a, b, size).ok_or(InterpError::DivideByZero)?;
    self.write_wide(&out, value)
}
```

и в `eval.rs`:

```rust
/// `None` — деление на ноль или знаковое переполнение: у процессора оба
/// суть #DE.
pub(crate) fn divide(code: OpCode, a: u128, b: u128, size: u16) -> Option<u128> {
    let ua = mask(a, size);
    let ub = mask(b, size);
    if ub == 0 {
        return None;
    }
    let value = match code {
        OpCode::IntDiv => ua / ub,
        OpCode::IntRem => ua % ub,
        OpCode::IntSDiv | OpCode::IntSRem => {
            let sa = sign_extend(a, size) as i128;
            let sb = sign_extend(b, size) as i128;
            // Для ширины < 16 переполнение MIN / -1 не выходит за i128, но
            // результат не помещается в ширину — это тоже #DE.
            let q = sa.checked_div(sb)?;
            let bits = u32::from(size) * 8;
            if bits < 128 {
                let min = -(1i128 << (bits - 1));
                let max = (1i128 << (bits - 1)) - 1;
                if q < min || q > max {
                    return None;
                }
            }
            if code == OpCode::IntSDiv { q as u128 } else { sa.checked_rem(sb)? as u128 }
        }
        _ => unreachable!(),
    };
    Some(mask(value, size))
}
```

`InterpError::DivideByZero` с `#[error("division by zero or signed overflow")]`.

- [ ] **Step 5: Прогнать всё**

Run: `cargo test --workspace` — все прежние тесты и `wide_test` PASS. Оракул A2 не должен измениться: `u128` расширяет, не меняет.

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-ir crates/vect-vir-interp
git commit -m "interp: sixteen-byte values, PIECE, and division that refuses zero instead of panicking"
```

---

## Task 4: `leave`, `cdq`-семейство, `xchg`, `xadd`, `bswap`

**Files:**
- Modify: `crates/vect-lift/src/x86/data.rs`, `crates/vect-lift/src/x86/mod.rs`
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- Consumes: `Emitter`, `read_operand`, `write_operand`, `alu_result_flags`, `aux_flag` (сделать `pub(super)` в `alu.rs`).

- [ ] **Step 1: Тесты оракула (64)**

В `oracle_mode64.rs`:

```rust
#[test]
fn leave_restores_rsp_and_pops_rbp() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rbp, rsp)?;
        a.sub(rsp, 0x20i32)?;
        a.leave()
    })
    .expect("leave");
}

#[test]
fn the_sign_extension_family_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.cdq()).expect("cdq");
    o.check(|a| a.cqo()).expect("cqo");
    o.check(|a| a.cwd()).expect("cwd");
    o.check(|a| a.cdqe()).expect("cdqe");
    o.check(|a| a.cwde()).expect("cwde");
    o.check(|a| a.cbw()).expect("cbw");
}

#[test]
fn xchg_swaps_registers_and_memory() {
    let mut o = Oracle::new(64);
    o.check(|a| a.xchg(rax, rcx)).expect("xchg r, r");
    o.check(|a| a.xchg(qword_ptr(rsp + 8), rcx)).expect("xchg m, r");
    o.check(|a| a.xchg(al, ah)).expect("xchg al, ah");
}

#[test]
fn xadd_adds_and_hands_back_the_old_value_with_flags() {
    let mut o = Oracle::new(64);
    o.check(|a| a.xadd(rax, rcx)).expect("xadd r, r");
    o.check(|a| a.xadd(qword_ptr(rsp + 8), rcx)).expect("xadd m, r");
}

#[test]
fn bswap_reverses_bytes_in_both_widths() {
    let mut o = Oracle::new(64);
    o.check(|a| a.bswap(rax)).expect("bswap r64");
    o.check(|a| a.bswap(eax)).expect("bswap r32");
}
```

В `oracle_mode32.rs` — те же без `cqo/cdqe` и с `e*`-именами; `bswap eax`; `leave` с `ebp/esp`.

Run: `cargo test -p vect-lift --test oracle_mode64` — FAIL: `Unsupported`.

- [ ] **Step 2: Реализация в `data.rs`**

В `lift_data` добавить ветки (и мнемоники в диспетчер `mod.rs`: `Leave | Cdq | Cqo | Cwd | Cdqe | Cwde | Cbw | Xchg | Xadd | Bswap => self.lift_data(insn, out)`):

```rust
Mnemonic::Leave => {
    // rsp = rbp; rbp = pop. Ширина — шаг стека от декодера, как у pop.
    let step = stack_delta(insn)?;
    let width = slot_width(insn, step)?;
    let bp = Varnode::reg(40, width);
    let sp_w = Varnode::reg(32, width);
    e.unary(OpCode::Copy, sp_w, bp);
    let slot = e.temp(ptr);
    e.unary(OpCode::Copy, slot, sp);
    let value = e.temp(width);
    e.unary(OpCode::Load, value, slot);
    e.binary(OpCode::IntAdd, sp, sp, Varnode::constant(step.unsigned_abs(), sp.size));
    e.unary(OpCode::Copy, bp, value);
    Ok(())
}
Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cwd => {
    // rdx = старшая половина SExt(rax, 2w).
    let w: u16 = match insn.mnemonic() { Mnemonic::Cwd => 2, Mnemonic::Cdq => 4, _ => 8 };
    let ax = Varnode::reg(0, w);
    let wide = e.temp(w * 2);
    e.unary(OpCode::IntSExt, wide, ax);
    let hi = e.temp(w);
    e.binary(OpCode::SubPiece, hi, wide, Varnode::constant(u64::from(w), 1));
    let dx = Varnode::reg(16, w);
    if bits == 64 && w == 4 {
        e.unary(OpCode::IntZExt, Varnode::reg(16, 8), hi);
    } else {
        e.unary(OpCode::Copy, dx, hi);
    }
    Ok(())
}
Mnemonic::Cdqe | Mnemonic::Cwde | Mnemonic::Cbw => {
    let (from, to): (u16, u16) = match insn.mnemonic() {
        Mnemonic::Cbw => (1, 2),
        Mnemonic::Cwde => (2, 4),
        _ => (4, 8),
    };
    let src = Varnode::reg(0, from);
    let widened = e.temp(to);
    e.unary(OpCode::IntSExt, widened, src);
    if bits == 64 && to == 4 {
        e.unary(OpCode::IntZExt, Varnode::reg(0, 8), widened);
    } else {
        e.unary(OpCode::Copy, Varnode::reg(0, to), widened);
    }
    Ok(())
}
Mnemonic::Xchg => {
    // Оба операнда читаются до любой записи: адрес памяти считается один
    // раз, и снимок значения берётся до того, как первая запись его изменит.
    let a = read_operand(&mut e, insn, 0, ptr)?;
    let b = read_operand(&mut e, insn, 1, ptr)?;
    let ta = e.temp(a.size);
    let tb = e.temp(b.size);
    e.unary(OpCode::Copy, ta, a);
    e.unary(OpCode::Copy, tb, b);
    write_operand(&mut e, insn, 0, tb, ptr, bits)?;
    write_operand(&mut e, insn, 1, ta, ptr, bits)
}
Mnemonic::Xadd => {
    let a = read_operand(&mut e, insn, 0, ptr)?;
    let b = read_operand(&mut e, insn, 1, ptr)?;
    let old_a = e.temp(a.size);
    e.unary(OpCode::Copy, old_a, a);
    let sum = e.temp(a.size);
    e.binary(OpCode::IntAdd, sum, a, b);
    e.binary(OpCode::IntCarry, CF, a, b);
    e.binary(OpCode::IntSCarry, OF, a, b);
    super::alu::aux_flag(&mut e, a, b, false);
    super::alu_result_flags(&mut e, sum);
    write_operand(&mut e, insn, 0, sum, ptr, bits)?;
    write_operand(&mut e, insn, 1, old_a, ptr, bits)
}
Mnemonic::Bswap => {
    let a = read_operand(&mut e, insn, 0, ptr)?;
    let n = a.size;
    // Байты вырезаются SubPiece и склеиваются Piece в обратном порядке.
    let mut acc: Option<Varnode> = None;
    for i in 0..n {
        let byte = e.temp(1);
        e.binary(OpCode::SubPiece, byte, a, Varnode::constant(u64::from(i), 1));
        acc = Some(match acc {
            None => byte,
            Some(prev) => {
                let glued = e.temp(prev.size + 1);
                // prev — уже собранные младшие байты источника, они становятся
                // старшими результата: prev слева, новый байт справа.
                e.binary(OpCode::Piece, glued, prev, byte);
                glued
            }
        });
    }
    write_operand(&mut e, insn, 0, acc.expect("ширина не ноль"), ptr, bits)
}
```

`xchg`, где обе записи через `write_operand` с памятью, вычисляют `effective_address` дважды — это допустимо (адрес зависит только от регистров, которые `xchg m, r` не меняет до второй записи? — **меняет**, если регистр-источник участвует в адресе: `xchg [rax], rax`). Поэтому: если операнд 0 — память, считать адрес **один раз** до записей и писать `Store` вручную:

```rust
Mnemonic::Xchg if insn.op0_kind() == iced_x86::OpKind::Memory => {
    let addr = effective_address(&mut e, insn, ptr)?;
    let size = regfile::varnode_of(insn.op_register(1)).ok_or(LiftError::UnsupportedOperand { mnemonic: "Xchg".into(), index: 1 })?.size;
    let mem = e.temp(size);
    e.unary(OpCode::Load, mem, addr);
    let reg = read_operand(&mut e, insn, 1, ptr)?;
    let old_reg = e.temp(size);
    e.unary(OpCode::Copy, old_reg, reg);
    e.push(Op::new(OpCode::Store, &[addr, old_reg]));
    write_operand(&mut e, insn, 1, mem, ptr, bits)
}
```

То же для `xadd m, r`. Добавьте в тесты `xchg qword_ptr(rax), rax` после `mov rax, rsp` — ровно этот случай.

`bswap r32` в 64-бит: `write_operand` сам расширит нулями — правило регистра, не инструкции.

- [ ] **Step 3: Прогнать, перепись, коммит**

Run: `cargo test -p vect-lift` — PASS. Добавить все мнемоники в `covered()` обоих режимов в `coverage.rs` (в 32-бит без `cqo/cdqe`). `census` до/после по kernel32 и wintrust32 — в сообщение коммита.

```bash
git commit -m "leave, xchg, xadd, bswap and the sign-extension family, under the oracle"
```

---

## Task 5: `imul`, `mul`, `div`, `idiv`

**Files:**
- Create: `crates/vect-lift/src/x86/mul.rs`
- Modify: `mod.rs` (диспетчер), `tests/oracle/mod.rs` (исключения флагов по `Code`)
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- Produces: `X86Lifter::lift_mul(&self, insn, out)`.
- Оракул: `const UNDEFINED_FLAGS: &[(fn(Code) -> bool, u64)]` — предикат по `Code` и маска флагов, которые для него не сравниваются. Для `imul/mul`: `PF | AF | ZF | SF`; для `div/idiv`: все шесть. (Intel SDM: IMUL — «SF, ZF, AF, PF undefined»; DIV — «CF, OF, SF, ZF, AF, PF undefined».)

- [ ] **Step 1: Тесты**

```rust
#[test]
fn three_operand_imul_agrees_on_result_cf_and_of() {
    let mut o = Oracle::new(64);
    o.check(|a| a.imul_3(rax, rcx, 0x1234i32)).expect("imul r, r, imm");
    o.check(|a| a.imul_3(eax, ecx, -3i32)).expect("imul r32, r32, imm8");
    o.check(|a| a.imul_3(ax, cx, 0x7FFFi32)).expect("imul r16");
}

#[test]
fn two_operand_imul_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.imul_2(rax, rcx)).expect("imul r, r");
    o.check(|a| a.imul_2(rax, qword_ptr(rsp + 8))).expect("imul r, m");
}

#[test]
fn one_operand_mul_and_imul_fill_rdx_rax() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mul(rcx)).expect("mul r64");
    o.check(|a| a.imul(rcx)).expect("imul r64");
    o.check(|a| a.mul(ecx)).expect("mul r32");
    o.check(|a| a.mul(cl)).expect("mul r8 — результат в ax");
    o.check(|a| a.imul(cl)).expect("imul r8");
}

#[test]
fn division_agrees_where_the_processor_does_not_fault() {
    // Делитель гарантированно ненулевой и частное помещается: старшая
    // часть делимого обнуляется, делитель — единица плюс что-то.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.xor(edx, edx)?;
        a.or(rcx, 1i32)?;
        a.div(rcx)
    })
    .expect("div r64");
    o.check(|a| {
        a.mov(rdx, 0i64)?;
        a.mov(rax, 1000i64)?;
        a.mov(rcx, -7i64)?;
        a.idiv(rcx)
    })
    .expect("idiv r64");
    o.check(|a| {
        a.xor(edx, edx)?;
        a.or(ecx, 1i32)?;
        a.div(ecx)
    })
    .expect("div r32");
    o.check(|a| {
        a.mov(ax, 0x1234u32 as i32)?;
        a.mov(cl, 7i32)?;
        a.div(cl)
    })
    .expect("div r8 — ah:al");
}

#[test]
fn a_division_that_faults_is_an_error_on_both_sides_not_a_divergence() {
    let mut o = Oracle::new(64);
    let err = o.check(|a| {
        a.xor(ecx, ecx)?;
        a.div(rcx)
    });
    // remu64 генерирует #DE; интерпретатор — DivideByZero. Ни то, ни
    // другое — Diverged.
    assert!(!matches!(err, Err(OracleError::Diverged(_))), "{err:?}");
}
```

Для `idiv r64` с `rdx = 0, rax = 1000`: `mov rdx, 0` — законно. Для `imul r64` при `rdx:rax`: обе стороны определяют результат полностью.

- [ ] **Step 2: Реализация `mul.rs`**

```rust
//! Умножение и деление: `imul` в трёх формах, `mul`, `div`, `idiv`.
//!
//! Флаги, которые архитектура оставляет неопределёнными, не трогаются —
//! и оракул их для этих кодировок не сравнивает.

use iced_x86::{Instruction, Mnemonic};
use vect_ir::{OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile::{CF, OF};
use crate::LiftError;

/// Пара `rdx:rax` (или `ah:al` для байта) как (старшая, младшая).
fn accumulator_pair(w: u16) -> (Varnode, Varnode) {
    if w == 1 { (Varnode::reg(1, 1), Varnode::reg(0, 1)) } else { (Varnode::reg(16, w), Varnode::reg(0, w)) }
}

impl super::X86Lifter {
    pub(super) fn lift_mul(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        match (m, insn.op_count()) {
            // imul r, r/m  и  imul r, r/m, imm: усечённое произведение,
            // CF = OF = «полное не помещается».
            (Mnemonic::Imul, 2) | (Mnemonic::Imul, 3) => {
                let (a, b) = if insn.op_count() == 2 {
                    (read_operand(&mut e, insn, 0, ptr)?, read_operand(&mut e, insn, 1, ptr)?)
                } else {
                    (read_operand(&mut e, insn, 1, ptr)?, read_operand(&mut e, insn, 2, ptr)?)
                };
                let w = a.size;
                let wa = e.temp(w * 2);
                let wb = e.temp(w * 2);
                e.unary(OpCode::IntSExt, wa, a);
                e.unary(OpCode::IntSExt, wb, b);
                let full = e.temp(w * 2);
                e.binary(OpCode::IntMult, full, wa, wb);
                let result = e.temp(w);
                e.binary(OpCode::SubPiece, result, full, Varnode::constant(0, 1));
                let back = e.temp(w * 2);
                e.unary(OpCode::IntSExt, back, result);
                e.binary(OpCode::IntNotEqual, CF, full, back);
                e.unary(OpCode::Copy, OF, CF);
                write_operand(&mut e, insn, 0, result, ptr, bits)
            }
            // Одноместные: произведение в пару регистров.
            (Mnemonic::Imul, 1) | (Mnemonic::Mul, 1) => {
                let b = read_operand(&mut e, insn, 0, ptr)?;
                let w = b.size;
                let (hi, lo) = accumulator_pair(w);
                let ext = if m == Mnemonic::Imul { OpCode::IntSExt } else { OpCode::IntZExt };
                let wa = e.temp(w * 2);
                let wb = e.temp(w * 2);
                e.unary(ext, wa, lo);
                e.unary(ext, wb, b);
                let full = e.temp(w * 2);
                e.binary(OpCode::IntMult, full, wa, wb);
                let lo_res = e.temp(w);
                let hi_res = e.temp(w);
                e.binary(OpCode::SubPiece, lo_res, full, Varnode::constant(0, 1));
                e.binary(OpCode::SubPiece, hi_res, full, Varnode::constant(u64::from(w), 1));
                // CF = OF: для mul — старшая часть ненулевая; для imul —
                // полное произведение не равно знаковому расширению младшей.
                if m == Mnemonic::Mul {
                    e.binary(OpCode::IntNotEqual, CF, hi_res, Varnode::constant(0, w));
                } else {
                    let back = e.temp(w * 2);
                    e.unary(OpCode::IntSExt, back, lo_res);
                    e.binary(OpCode::IntNotEqual, CF, full, back);
                }
                e.unary(OpCode::Copy, OF, CF);
                write_pair(&mut e, hi, lo, hi_res, lo_res, bits);
                Ok(())
            }
            (Mnemonic::Div, 1) | (Mnemonic::Idiv, 1) => {
                let b = read_operand(&mut e, insn, 0, ptr)?;
                let w = b.size;
                let (hi, lo) = accumulator_pair(w);
                let dividend = e.temp(w * 2);
                e.binary(OpCode::Piece, dividend, hi, lo);
                let wb = e.temp(w * 2);
                let (ext, div, rem) = if m == Mnemonic::Div {
                    (OpCode::IntZExt, OpCode::IntDiv, OpCode::IntRem)
                } else {
                    (OpCode::IntSExt, OpCode::IntSDiv, OpCode::IntSRem)
                };
                e.unary(ext, wb, b);
                let q = e.temp(w * 2);
                let r = e.temp(w * 2);
                e.binary(div, q, dividend, wb);
                e.binary(rem, r, dividend, wb);
                // Частное, не помещающееся в w, — #DE у процессора; здесь
                // оно усекается. Оракул такие состояния не подаёт (см. тест
                // `a_division_that_faults_...`), а лифтер не притворяется,
                // что умеет генерировать исключения: это работа эмулятора.
                let q_w = e.temp(w);
                let r_w = e.temp(w);
                e.binary(OpCode::SubPiece, q_w, q, Varnode::constant(0, 1));
                e.binary(OpCode::SubPiece, r_w, r, Varnode::constant(0, 1));
                write_pair(&mut e, hi, lo, r_w, q_w, bits);
                Ok(())
            }
            (other, n) => Err(LiftError::Unsupported(format!("{other:?} с {n} операндами"))),
        }
    }
}

/// Записать пару (старшая, младшая) с правилом обнуления 32-битных имён.
fn write_pair(e: &mut Emitter<'_>, hi: Varnode, lo: Varnode, hi_v: Varnode, lo_v: Varnode, bits: u32) {
    for (dst, v) in [(hi, hi_v), (lo, lo_v)] {
        if bits == 64 && dst.size == 4 {
            e.unary(OpCode::IntZExt, Varnode::reg(dst.offset, 8), v);
        } else {
            e.unary(OpCode::Copy, dst, v);
        }
    }
}
```

Диспетчер: `Mnemonic::Imul | Mnemonic::Mul | Mnemonic::Div | Mnemonic::Idiv => self.lift_mul(insn, out)`.

**Проверить исполнением, не чтением:** `imul r16, r/m16, imm8` — `read_operand` для `imm8` даёт константу ширины «другого операнда» (`other_operand_size` смотрит на операнд 0 при `i = 2`? нет — на операнд `0` только для `i == 1`, иначе на `0`... для `i = 2` `other = 0`, ширина операнда 0 = 2 — верно). Оракул это подтвердит.

- [ ] **Step 3: Исключения флагов в оракуле**

В `oracle/mod.rs`:

```rust
/// Флаги, которые архитектура оставляет неопределёнными (Intel SDM, том 2,
/// раздел «Flags Affected» соответствующей инструкции). Сравнивать их —
/// тюнинг под внутренности эмулятора, не проверка семантики.
fn undefined_flags(insn: &Instruction) -> Flags {
    use iced_x86::Mnemonic as M;
    match insn.mnemonic() {
        M::Imul | M::Mul => Flags::PF | Flags::AF | Flags::ZF | Flags::SF,
        M::Div | M::Idiv => Flags::CF | Flags::PF | Flags::AF | Flags::ZF | Flags::SF | Flags::OF,
        _ => Flags::empty(),
    }
}
```

`run_state` после подъёма собирает объединение `undefined_flags` по всем инструкциям сборки и пропускает эти биты при сравнении. Тест на это: `check_against_wrong_lift` не касается флагов — достаточно того, что `mul` с испорченным подъёмом регистра всё ещё падает (добавьте `o.check_against_wrong_lift(|a| a.mul(rcx))` → `Diverged`).

- [ ] **Step 4: Прогнать, перепись, коммит**

`cargo test -p vect-lift` PASS; `coverage.rs` — `imul` (три формы), `mul`, `div`, `idiv` в обоих режимах; `census` до/после.

```bash
git commit -m "imul, mul, div, idiv: the full product in twice the width, and undefined flags left alone"
```

---

## Task 6: `adc`, `sbb`

**Files:**
- Modify: `crates/vect-lift/src/x86/alu.rs`, `mod.rs`
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

- [ ] **Step 1: Тесты**

```rust
#[test]
fn adc_and_sbb_agree_with_the_carry_both_clear_and_set() {
    // Состояния #1 и #6 различаются только CF; на них adc обязан дать
    // разные результаты — иначе это add.
    let mut o = Oracle::new(64);
    o.check(|a| a.adc(rax, rcx)).expect("adc r, r");
    o.check(|a| a.sbb(rax, rcx)).expect("sbb r, r");
    o.check(|a| a.adc(rax, 1i32)).expect("adc r, imm");
    o.check(|a| a.sbb(qword_ptr(rsp + 8), rcx)).expect("sbb m, r");
    o.check(|a| a.sbb(eax, eax)).expect("sbb eax, eax — идиома «−CF»");
    o.check(|a| a.adc(al, cl)).expect("adc r8");
}
```

- [ ] **Step 2: Реализация**

Перенос и переполнение считаются **в удвоенной ширине**, где трём слагаемым
не тесно: `CF` — старшая половина беззнаковой точной суммы ненулевая (для
вычитания — точная разность отрицательна), `OF` — знаковая точная сумма не
равна знаковому расширению усечённого результата. Одна схема на оба флага;
«или» двух переносов от двух сложений здесь не годится: для `OF` оно
неверно (`MIN − 0 − 1` переполняется на втором шаге, первый чист, но
`SBORROW(partial, 1)` этого не видит так, как видит точная арифметика), а
писать два разных приёма для двух флагов одной инструкции — лишний способ
ошибиться в одном из них.

В `alu.rs`:

```rust
/// `a ± b ± CF` с флагами через удвоенную ширину.
///
/// Пишет `result`, `CF`, `OF`, `AF`. ZF/SF/PF — `alu_result_flags`, как у всех.
fn add_with_carry(e: &mut Emitter<'_>, a: Varnode, b: Varnode, result: Varnode, sub: bool) {
    let w = a.size;
    let w2 = w * 2;
    let cf_w = e.temp(w2);
    e.unary(OpCode::IntZExt, cf_w, CF);

    // Беззнаковая точная величина — для результата и CF.
    let ua = e.temp(w2);
    let ub = e.temp(w2);
    e.unary(OpCode::IntZExt, ua, a);
    e.unary(OpCode::IntZExt, ub, b);
    let ut = e.temp(w2);
    let uexact = e.temp(w2);
    if sub {
        e.binary(OpCode::IntSub, ut, ua, ub);
        e.binary(OpCode::IntSub, uexact, ut, cf_w);
    } else {
        e.binary(OpCode::IntAdd, ut, ua, ub);
        e.binary(OpCode::IntAdd, uexact, ut, cf_w);
    }
    e.binary(OpCode::SubPiece, result, uexact, Varnode::constant(0, 1));
    // CF: сложение — старшая половина ненулевая; вычитание — заём, то есть
    // точная разность «отрицательна» в w2 (старший бит).
    let hi = e.temp(w);
    e.binary(OpCode::SubPiece, hi, uexact, Varnode::constant(u64::from(w), 1));
    if sub {
        e.binary(OpCode::IntSLess, CF, uexact, Varnode::constant(0, w2));
    } else {
        e.binary(OpCode::IntNotEqual, CF, hi, Varnode::constant(0, w));
    }

    // Знаковая точная величина — для OF.
    let sa = e.temp(w2);
    let sb = e.temp(w2);
    e.unary(OpCode::IntSExt, sa, a);
    e.unary(OpCode::IntSExt, sb, b);
    let st = e.temp(w2);
    let sexact = e.temp(w2);
    if sub {
        e.binary(OpCode::IntSub, st, sa, sb);
        e.binary(OpCode::IntSub, sexact, st, cf_w);
    } else {
        e.binary(OpCode::IntAdd, st, sa, sb);
        e.binary(OpCode::IntAdd, sexact, st, cf_w);
    }
    let back = e.temp(w2);
    e.unary(OpCode::IntSExt, back, result);
    e.binary(OpCode::IntNotEqual, OF, sexact, back);

    // AF: младшие полубайты плюс перенос — в байте места хватает.
    let la = e.temp(1);
    let lb = e.temp(1);
    let ba = e.temp(1);
    let bb = e.temp(1);
    e.binary(OpCode::SubPiece, ba, a, Varnode::constant(0, 1));
    e.binary(OpCode::SubPiece, bb, b, Varnode::constant(0, 1));
    e.binary(OpCode::IntAnd, la, ba, Varnode::constant(0x0F, 1));
    e.binary(OpCode::IntAnd, lb, bb, Varnode::constant(0x0F, 1));
    let lb_c = e.temp(1);
    e.binary(OpCode::IntAdd, lb_c, lb, CF);
    if sub {
        e.binary(OpCode::IntLess, AF, la, lb_c);
    } else {
        let sum = e.temp(1);
        e.binary(OpCode::IntAdd, sum, la, lb_c);
        e.binary(OpCode::IntLess, AF, Varnode::constant(0x0F, 1), sum);
    }
}
```

`CF` читается **до** любой записи в `CF` — `cf_w` берётся первой операцией, и это
не случайность, а инвариант функции: запишите его в комментарий. В `lift_alu`,
ветки двухместных, после `Mnemonic::Add`:

```rust
Mnemonic::Adc => add_with_carry(&mut e, a, b, result, false),
Mnemonic::Sbb => add_with_carry(&mut e, a, b, result, true),
```

(`result` уже заведён выше как `e.temp(a.size)`; `alu_result_flags` и
`write_operand` — общий хвост, как у `add`.) Для `w = 8` удвоенная ширина —
16 байт: это задача 3.

Диспетчер: `Mnemonic::Adc | Mnemonic::Sbb` → `lift_alu`.

- [ ] **Step 3: Прогнать, перепись, коммит**

```bash
git commit -m "adc and sbb: carry and overflow computed in twice the width, where they cannot be half right"
```

---

## Task 7: `rol`, `ror`, `rcl`, `rcr`

**Files:**
- Modify: `crates/vect-lift/src/x86/shift.rs`, `mod.rs`
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- `mux_flag`, `msb_of` → `pub(super)`.
- Оракул: `undefined_flags` дополняется: `Rol | Ror | Rcl | Rcr` → `OF` **при count ≠ 1**. Оракул этого условия не знает → исключить `OF` для этих мнемоник целиком, а OF при count = 1 проверить отдельным тестом с `check_against_wrong_lift`-логикой? Нет: проще и честнее — тесты с count = 1 идут отдельной сборкой, и для неё оракул сравнивает OF. Реализация: `undefined_flags(insn)` возвращает `OF` для rotate, **если** `insn.op1_kind() != OpKind::Immediate8 || insn.immediate8() != 1`. Для `rol r, cl` OF исключается всегда (count в состоянии, не известен статически).

- [ ] **Step 1: Тесты**

```rust
#[test]
fn rotates_agree_including_count_zero_and_full_width() {
    let mut o = Oracle::new(64);
    o.check(|a| a.rol(rax, 1u32)).expect("rol 1 — OF определён");
    o.check(|a| a.ror(rax, 1u32)).expect("ror 1");
    o.check(|a| a.rol(rax, 13u32)).expect("rol 13");
    o.check(|a| a.ror(eax, 7u32)).expect("ror r32");
    o.check(|a| a.ror(ax, 20u32)).expect("ror r16 на 20 — счётчик по модулю 16");
    o.check(|a| a.rol(rax, cl)).expect("rol r, cl");
    o.check(|a| a.ror(rax, 64u32)).expect("ror на 64 — маска даёт 0, флаги не тронуты");
    o.check(|a| a.ror(al, cl)).expect("ror r8, cl — счётчик по модулю 8 после маски 0x1F");
}

#[test]
fn rotates_through_carry_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.rcl(rax, 1u32)).expect("rcl 1");
    o.check(|a| a.rcr(rax, 1u32)).expect("rcr 1");
    o.check(|a| a.rcl(eax, cl)).expect("rcl r32, cl");
    o.check(|a| a.rcr(ax, 5u32)).expect("rcr r16");
}
```

- [ ] **Step 2: Реализация**

В `shift.rs`, новая функция `lift_rotate`, диспетчер: `Rol | Ror | Rcl | Rcr => self.lift_rotate(insn, out)`.

Счётчик: маска как у сдвигов (`0x3F`/`0x1F`), затем для `rol/ror` — `count mod w` (для `w = 64` маска и модуль совпадают; для 8/16 — `IntRem` не нужен, `IntAnd (w−1)` при степенях двойки). Для `rcl/rcr` — `count mod (w + 1)`, и это **не** степень двойки: `IntRem count, (w+1)` — вот зачем `IntRem` в интерпретаторе.

`rol`: `result = (a << n) | (a >> (w − n))`; при `n = 0` второй сдвиг на `w` даёт 0 в семантике `IntRight` — верно. `CF = lsb(result)` (для `rol`), `msb(result)` (для `ror`). `OF` при `n = 1`: `rol` → `msb(result) ^ CF`; `ror` → `msb(result) ^ msb-1(result)`. Все флаги — под `nonzero` через `mux_flag`, как в сдвигах (`n = 0` не трогает ни CF, ни OF). Результат при `n = 0` — прежнее значение, что `rol` и даёт.

`rcl` на `w + 1` битах: `x = Piece(CF:1, a)` в `w + 1`… ширины варнодов — байты. Работать в `2w`: `x = (ZExt(CF) << w) | ZExt(a)`; `rotated = (x << n) | (x >> (w + 1 − n))` **по модулю `2^(w+1)`** — маска `IntAnd (2^(w+1) − 1)` после каждого сдвига; результат = `SubPiece(rotated, 0)`, `CF = (rotated >> w) & 1`. `OF` при `n = 1`: `rcl` → `msb(result) ^ CF_new`; `rcr` → `msb(result) ^ msb-1(result)`. Для `w = 8` (64-бит операнд) `2w = 16` — интерпретатор `u128` это держит (задача 3), константа `2^65 − 1` не помещается в `Varnode::constant(u64)` — маску строить как `IntSub(IntLeft(1, 65), 1)` в temp `16`... Проще: `x` и сдвиги в `16` байтах, маска = `(1 << (w·8 + 1)) − 1` вычисляется в VIR: `one = const(1,16); sh = IntLeft(one, w·8+1); m = IntSub(sh, 1)`.

- [ ] **Step 3: Прогнать, перепись, коммит**

```bash
git commit -m "rol, ror, rcl, rcr: the count modulo the width, and OF only where the manual defines it"
```

---

## Task 8: `cmovcc`, `setcc`

**Files:**
- Modify: `crates/vect-lift/src/x86/control.rs` (`condition` → `pub(super)`), `data.rs`, `mod.rs`
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

- [ ] **Step 1: Тесты**

```rust
#[test]
fn every_setcc_agrees_on_both_outcomes() {
    let mut o = Oracle::new(64);
    // Состояния различаются флагами, так что каждая из шестнадцати
    // получает и истину, и ложь на 32 прогонах.
    o.check(|a| a.sete(al)).expect("sete");
    o.check(|a| a.setne(cl)).expect("setne");
    o.check(|a| a.setb(al)).expect("setb");
    o.check(|a| a.setae(al)).expect("setae");
    o.check(|a| a.setl(al)).expect("setl");
    o.check(|a| a.setge(al)).expect("setge");
    o.check(|a| a.setle(al)).expect("setle");
    o.check(|a| a.setg(al)).expect("setg");
    o.check(|a| a.seta(al)).expect("seta");
    o.check(|a| a.setbe(al)).expect("setbe");
    o.check(|a| a.sets(al)).expect("sets");
    o.check(|a| a.setns(al)).expect("setns");
    o.check(|a| a.seto(al)).expect("seto");
    o.check(|a| a.setno(al)).expect("setno");
    o.check(|a| a.setp(al)).expect("setp");
    o.check(|a| a.setnp(al)).expect("setnp");
    o.check(|a| a.setne(byte_ptr(rsp + 8))).expect("setne m8");
}

#[test]
fn cmovcc_moves_only_when_the_condition_holds() {
    let mut o = Oracle::new(64);
    o.check(|a| a.cmove(rax, rcx)).expect("cmove");
    o.check(|a| a.cmovne(eax, ecx)).expect("cmovne r32 — верх обнуляется В ОБОИХ случаях");
    o.check(|a| a.cmovl(rax, qword_ptr(rsp + 8))).expect("cmovl r, m");
    o.check(|a| a.cmovns(ax, cx)).expect("cmovns r16");
    o.check(|a| a.cmovg(rax, rcx)).expect("cmovg");
    o.check(|a| a.cmovbe(rax, rcx)).expect("cmovbe");
}
```

`cmov r32` в 64-бит **обнуляет верх даже при ложном условии** — это правило записи в 32-битное имя; `write_operand` его даёт бесплатно, если писать всегда (выбранное значение = старое или новое).

- [ ] **Step 2: Реализация в `data.rs`**

Диспетчер, **до** ветки `flow_control() == ConditionalBranch` не нужно: `cmovcc/setcc` не `ConditionalBranch`. Добавить:

```rust
Mnemonic::Seta | ... (16 имён) => self.lift_setcc(insn, out),
Mnemonic::Cmova | ... (16 имён) => self.lift_cmovcc(insn, out),
```

Отбирать по `insn.condition_code() != ConditionCode::None && !ConditionalBranch`? Журнал A2 уже обжёгся на `condition_code`; поимённый список из 16 + 16 надёжнее и проверяется переписью. (`Cmovcc` — iced-имена `Cmova, Cmovae, Cmovb, Cmovbe, Cmove, Cmovg, Cmovge, Cmovl, Cmovle, Cmovne, Cmovno, Cmovnp, Cmovns, Cmovo, Cmovp, Cmovs`; `Setcc` аналогично.)

```rust
pub(super) fn lift_setcc(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
    let ptr = self.pointer_size_inner();
    let mut e = Emitter::new(out, insn.ip());
    let cond = super::control::condition(&mut e, insn.condition_code())?;
    // Предикат уже однобайтовый 0/1 — ровно то, что setcc пишет.
    write_operand(&mut e, insn, 0, cond, ptr, self.bits_inner())
}

pub(super) fn lift_cmovcc(&self, insn: &Instruction, out: &mut FuncIr) -> Result<(), LiftError> {
    let ptr = self.pointer_size_inner();
    let bits = self.bits_inner();
    let mut e = Emitter::new(out, insn.ip());
    let dst = read_operand(&mut e, insn, 0, ptr)?;
    let src = read_operand(&mut e, insn, 1, ptr)?;
    let cond = super::control::condition(&mut e, insn.condition_code())?;
    // mask = 0 − ZExt(cond): все единицы при истине, ноль при лжи.
    let cz = e.temp(dst.size);
    e.unary(OpCode::IntZExt, cz, cond);
    let mask = e.temp(dst.size);
    e.binary(OpCode::IntSub, mask, Varnode::constant(0, dst.size), cz);
    let not_mask = e.temp(dst.size);
    e.unary(OpCode::IntNot, not_mask, mask);
    let take_src = e.temp(dst.size);
    let keep_dst = e.temp(dst.size);
    e.binary(OpCode::IntAnd, take_src, src, mask);
    e.binary(OpCode::IntAnd, keep_dst, dst, not_mask);
    let chosen = e.temp(dst.size);
    e.binary(OpCode::IntOr, chosen, take_src, keep_dst);
    write_operand(&mut e, insn, 0, chosen, ptr, bits)
}
```

`cmov r, m` при ложном условии на x86 **всё равно читает память** (может дать #PF) — `Load` безусловный здесь это и делает.

- [ ] **Step 3: Прогнать, перепись, коммит**

```bash
git commit -m "cmovcc and setcc: the sixteen conditions as data, with the mask instead of a branch"
```

---

## Task 9: xmm в регистровом файле, SSE-пересылки и побитовые

**Files:**
- Modify: `crates/vect-lift/src/x86/regfile.rs`, `operand.rs`, `mod.rs`
- Create: `crates/vect-lift/src/x86/sse.rs`
- Modify: `tests/oracle/mod.rs` (xmm в состоянии и сравнении), `tests/regfile_test.rs`
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- `regfile::REG_FILE_BYTES = 512`; `regfile::XMM_BASE: u64 = 256`; `varnode_of(XMMn) = reg(256 + n·16, 16)`; `regfile::xmm(n: u8) -> Varnode`.
- `State.xmm` заполняется генератором (граничные: нули, все единицы, узор; случайные — два `value()`).
- Оракул: `engine.xmm_write(RemuReg::XMM0 + n)` — имена `remu64::Register::XMM0..XMM15`; сравнение через `engine.xmm_read` против `machine.read_wide(xmm(n))`.

- [ ] **Step 1: Регистровый файл**

```rust
pub const REG_FILE_BYTES: usize = 512;
/// Начало векторных регистров: `xmm{n}` по `XMM_BASE + n * 16`.
pub const XMM_BASE: u64 = 256;

pub fn xmm(n: u8) -> Varnode {
    Varnode::reg(XMM_BASE + u64::from(n) * 16, 16)
}
```

В `varnode_of`: `R::XMM0..=R::XMM15` → `xmm(reg as u8 - R::XMM0 as u8)` (iced нумерует xmm подряд — подтвердите тестом в `regfile_test.rs`: `varnode_of(R::XMM15) == xmm(15)` и `xmm(15).end() <= REG_FILE_BYTES`). В 32-бит доступны только `xmm0..7`; декодер выше не даст.

Оракул `Machine::new(regfile::REG_FILE_BYTES)` подхватит 512 автоматически. `state.rs`: заполнять `xmm` (граничные: #0 — узор `seed(i) | seed(i+16) << 64`, #1 — нули, #2 — все единицы, остальные граничные — нули; случайные — `(value() as u128) << 64 | value()`).

- [ ] **Step 2: Тесты**

```rust
#[test]
fn full_width_vector_moves_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.movups(xmm0, xmm1)).expect("movups r, r");
    o.check(|a| a.movups(xmm2, xmmword_ptr(rsp + 0x10))).expect("movups r, m");
    o.check(|a| a.movups(xmmword_ptr(rsp + 0x20), xmm3)).expect("movups m, r");
    o.check(|a| a.movaps(xmm4, xmm5)).expect("movaps");
    o.check(|a| a.movdqa(xmm6, xmmword_ptr(rsp + 0x30))).expect("movdqa");
    o.check(|a| a.movdqu(xmmword_ptr(rsp + 0x40), xmm7)).expect("movdqu");
    o.check(|a| a.movaps(xmm15, xmm8)).expect("верхние восемь");
}

#[test]
fn partial_vector_moves_touch_only_the_lane_they_name() {
    let mut o = Oracle::new(64);
    o.check(|a| a.movsd(xmm0, xmm1)).expect("movsd r, r — верх приёмника сохраняется");
    o.check(|a| a.movsd(xmm0, qword_ptr(rsp + 8))).expect("movsd r, m — верх обнуляется");
    o.check(|a| a.movsd(qword_ptr(rsp + 8), xmm0)).expect("movsd m, r");
    o.check(|a| a.movlpd(xmm0, qword_ptr(rsp + 8))).expect("movlpd — низ, верх сохраняется");
    o.check(|a| a.movhpd(xmm0, qword_ptr(rsp + 8))).expect("movhpd — верх");
    o.check(|a| a.movlps(qword_ptr(rsp + 8), xmm0)).expect("movlps m, r");
    o.check(|a| a.movd(xmm0, eax)).expect("movd xmm, r32 — обнуляет остальное");
    o.check(|a| a.movq(xmm0, rax)).expect("movq xmm, r64");
    o.check(|a| a.movd(eax, xmm0)).expect("movd r32, xmm");
    o.check(|a| a.movq(rax, xmm0)).expect("movq r64, xmm");
    o.check(|a| a.movq(xmm0, xmm1)).expect("movq xmm, xmm — обнуляет верх");
    o.check(|a| a.movss(xmm0, xmm1)).expect("movss r, r");
    o.check(|a| a.movss(xmm0, dword_ptr(rsp + 8))).expect("movss r, m");
}

#[test]
fn vector_bitwise_ops_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.xorps(xmm0, xmm0)).expect("xorps self — идиома обнуления");
    o.check(|a| a.xorps(xmm0, xmm1)).expect("xorps");
    o.check(|a| a.xorpd(xmm0, xmm1)).expect("xorpd");
    o.check(|a| a.pxor(xmm0, xmmword_ptr(rsp + 0x10))).expect("pxor m");
    o.check(|a| a.andps(xmm0, xmm1)).expect("andps");
    o.check(|a| a.pand(xmm0, xmm1)).expect("pand");
    o.check(|a| a.andnps(xmm0, xmm1)).expect("andnps — NOT a AND b");
    o.check(|a| a.pandn(xmm0, xmm1)).expect("pandn");
    o.check(|a| a.orps(xmm0, xmm1)).expect("orps");
    o.check(|a| a.por(xmm0, xmm1)).expect("por");
}
```

32-бит: те же с `esp` и `xmm0..7`.

- [ ] **Step 3: Реализация `sse.rs`**

```rust
//! SSE: то, что выражается пересылкой и побитовой операцией на xmm.
//!
//! Всё остальное SSE — `INTRINSIC` (задача 12). Граница — не «вектор или
//! нет», а «выражается ли операция точно операциями IR, которые A3 умеет
//! читать».

use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{Emitter, effective_address, read_operand};
use super::regfile;
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_sse(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        match m {
            // Полная ширина: 16 байт из регистра или памяти в регистр или память.
            Mnemonic::Movups | Mnemonic::Movaps | Mnemonic::Movupd | Mnemonic::Movapd
            | Mnemonic::Movdqa | Mnemonic::Movdqu => {
                let src = read_operand(&mut e, insn, 1, ptr)?;
                write_vector(&mut e, insn, 0, src, ptr)
            }
            // Низ: 8 байт. В регистр из регистра — только низ (верх остаётся);
            // из памяти — верх обнуляется. Это правило SSE, не догадка:
            // SDM, MOVSD, «Operation».
            Mnemonic::Movsd | Mnemonic::Movss => {
                let lane: u16 = if m == Mnemonic::Movsd { 8 } else { 4 };
                match (insn.op0_kind(), insn.op1_kind()) {
                    (OpKind::Register, OpKind::Register) => {
                        let src = low_lane(insn, 1, lane)?;
                        let dst = low_lane(insn, 0, lane)?;
                        e.unary(OpCode::Copy, dst, src);
                        Ok(())
                    }
                    (OpKind::Register, OpKind::Memory) => {
                        let src = read_operand(&mut e, insn, 1, ptr)?; // ширина lane из memory_size
                        let full = regfile::varnode_of(insn.op_register(0)).ok_or(unsupported_operand(insn, 0))?;
                        e.unary(OpCode::IntZExt, full, src);
                        Ok(())
                    }
                    (OpKind::Memory, OpKind::Register) => {
                        let src = low_lane(insn, 1, lane)?;
                        let addr = effective_address(&mut e, insn, ptr)?;
                        e.push(Op::new(OpCode::Store, &[addr, src]));
                        Ok(())
                    }
                    _ => Err(LiftError::Unsupported(format!("{m:?}: вид операндов"))),
                }
            }
            // Низ/верх из памяти без обнуления другой половины.
            Mnemonic::Movlpd | Mnemonic::Movlps | Mnemonic::Movhpd | Mnemonic::Movhps => {
                let high = matches!(m, Mnemonic::Movhpd | Mnemonic::Movhps);
                let off: u64 = if high { 8 } else { 0 };
                if insn.op0_kind() == OpKind::Register {
                    let src = read_operand(&mut e, insn, 1, ptr)?;
                    let base = regfile::varnode_of(insn.op_register(0)).ok_or(unsupported_operand(insn, 0))?;
                    e.unary(OpCode::Copy, Varnode::reg(base.offset + off, 8), src);
                } else {
                    let base = regfile::varnode_of(insn.op_register(1)).ok_or(unsupported_operand(insn, 1))?;
                    let addr = effective_address(&mut e, insn, ptr)?;
                    e.push(Op::new(OpCode::Store, &[addr, Varnode::reg(base.offset + off, 8)]));
                }
                Ok(())
            }
            // movd/movq: в xmm — с обнулением остального; из xmm — младшие байты.
            Mnemonic::Movd | Mnemonic::Movq => {
                let dst_is_xmm = insn.op0_kind() == OpKind::Register && insn.op_register(0).is_xmm();
                if dst_is_xmm {
                    let src = read_operand(&mut e, insn, 1, ptr)?; // r32/r64/m32/m64 или xmm
                    let src_low = if src.size == 16 { Varnode::reg(src.offset, 8) } else { src };
                    let full = regfile::varnode_of(insn.op_register(0)).ok_or(unsupported_operand(insn, 0))?;
                    e.unary(OpCode::IntZExt, full, src_low);
                    Ok(())
                } else {
                    let lane: u16 = if m == Mnemonic::Movd { 4 } else { 8 };
                    let src = low_lane(insn, 1, lane)?;
                    super::operand::write_operand(&mut e, insn, 0, src, ptr, self.bits_inner())
                }
            }
            Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Pxor
            | Mnemonic::Andps | Mnemonic::Andpd | Mnemonic::Pand
            | Mnemonic::Andnps | Mnemonic::Andnpd | Mnemonic::Pandn
            | Mnemonic::Orps | Mnemonic::Orpd | Mnemonic::Por => {
                let a = read_operand(&mut e, insn, 0, ptr)?;
                let b = read_operand(&mut e, insn, 1, ptr)?;
                let result = e.temp(16);
                match m {
                    Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Pxor => e.binary(OpCode::IntXor, result, a, b),
                    Mnemonic::Andps | Mnemonic::Andpd | Mnemonic::Pand => e.binary(OpCode::IntAnd, result, a, b),
                    Mnemonic::Orps | Mnemonic::Orpd | Mnemonic::Por => e.binary(OpCode::IntOr, result, a, b),
                    _ => {
                        // andn: (NOT a) AND b — порядок операндов по манулу.
                        let na = e.temp(16);
                        e.unary(OpCode::IntNot, na, a);
                        e.binary(OpCode::IntAnd, result, na, b);
                    }
                }
                e.unary(OpCode::Copy, a, result);
                Ok(())
            }
            other => Err(LiftError::Unsupported(format!("{other:?}"))),
        }
    }
}

fn unsupported_operand(insn: &Instruction, index: u32) -> LiftError {
    LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index }
}

/// Младшие `lane` байт xmm-операнда `i`.
fn low_lane(insn: &Instruction, i: u32, lane: u16) -> Result<Varnode, LiftError> {
    let full = regfile::varnode_of(insn.op_register(i)).ok_or(unsupported_operand(insn, i))?;
    Ok(Varnode::reg(full.offset, lane))
}

/// Запись 16 байт в регистр или память.
fn write_vector(e: &mut Emitter<'_>, insn: &Instruction, i: u32, value: Varnode, ptr: u16) -> Result<(), LiftError> {
    match insn.op_kind(i) {
        OpKind::Register => {
            let dst = regfile::varnode_of(insn.op_register(i)).ok_or(unsupported_operand(insn, i))?;
            e.unary(OpCode::Copy, dst, value);
            Ok(())
        }
        OpKind::Memory => {
            let addr = effective_address(e, insn, ptr)?;
            e.push(Op::new(OpCode::Store, &[addr, value]));
            Ok(())
        }
        _ => Err(unsupported_operand(insn, i)),
    }
}
```

`read_operand` для памяти использует `memory_size().size()` — для `xmmword_ptr` это 16, для `qword_ptr` 8: ширина приезжает из декодера. `write_operand` для xmm-регистра в `operand.rs`: ветка `bits == 64 && dst.size == 4 && is_general_purpose` уже не заденет xmm (`is_general_purpose` — false); `Copy` в 16 байт сработает как есть. **Проверить** `is_general_purpose(XMM0) == false` тестом в `regfile_test.rs`.

**Оракул:** `run_state` — записать `st.xmm[n]` через `engine.xmm_write(xmm_reg(n), v)` и `machine.write_wide(regfile::xmm(n), v)`; сравнить все 16 после прогона. `xmm_reg(n)`: таблица `[RemuReg::XMM0, …, RemuReg::XMM15]` по именам — как `GP`, не по арифметике над enum. В 32-бит — сравнивать `xmm0..7`.

- [ ] **Step 4: Прогнать, перепись, коммит**

```bash
git commit -m "xmm in the register file, and vector moves that A3 can read as moves"
```

---

## Task 10: Сегментные базы `fs`/`gs`

**Files:**
- Modify: `regfile.rs`, `operand.rs`, `tests/oracle/mod.rs`, `tests/oracle/state.rs`
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- `regfile::FS_BASE = reg(FLAGS_BASE + 16, 8)`, `regfile::GS_BASE = reg(FLAGS_BASE + 24, 8)`.
- `State` получает `fs_base: u64, gs_base: u64` — всегда внутри `DATA` страницы: `DATA + 0x100` и `DATA + 0x900` (фикс., не случайные — иначе адрес выйдет за страницу).
- Оракул: `engine.set_fs_base`, `engine.set_gs_base`; `machine.write(FS_BASE, …)`.

- [ ] **Step 1: Тесты**

```rust
#[test]
fn a_gs_relative_load_reads_from_the_segment_base() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rax, qword_ptr(0x60).gs())).expect("mov rax, gs:[0x60] — TEB");
    o.check(|a| a.mov(rcx, qword_ptr(0x30).gs())).expect("gs:[0x30]");
    o.check(|a| a.mov(eax, dword_ptr(0x68).gs())).expect("32-битный из gs");
    o.check(|a| a.mov(qword_ptr(0x28).gs(), rax)).expect("запись в gs:");
    o.check(|a| a.mov(rax, qword_ptr(rcx + 0x10).gs())).expect("gs с базой-регистром");
}

// 32-бит: fs:[0x18], fs:[0x30] — TEB и PEB.
```

Пока `check_against_wrong_lift` на `gs:` не нужен: испорченный подъём с базой = 0 разошёлся бы по прочитанному значению (страница из генератора не нулевая) — оракул это ловит сам. Но **обязателен тест, что состояние #1 (нулевая страница) не единственное**: он уже есть — `states_are_deterministic…` и заполнение страницы.

- [ ] **Step 2: Реализация**

В `effective_address` заменить отказ:

```rust
let seg_base = match insn.segment_prefix() {
    iced_x86::Register::None | iced_x86::Register::CS | iced_x86::Register::DS
    | iced_x86::Register::ES | iced_x86::Register::SS => None,
    // В плоской модели у cs/ds/es/ss база ноль — и в 64-битном режиме
    // по определению, и под Windows в 32-битном. fs и gs — нет: там TEB.
    iced_x86::Register::FS => Some(regfile::FS_BASE),
    iced_x86::Register::GS => Some(regfile::GS_BASE),
    other => return Err(LiftError::Unsupported(format!("{mnemonic} с сегментом {other:?}"))),
};
```

и после вычисления `addr` (перед `Ok(addr)`):

```rust
if let Some(base) = seg_base {
    // База — 8 байт; в 32-битном режиме складываем в ширине указателя.
    let b = if ptr_size == 8 { base } else { Varnode::reg(base.offset, ptr_size) };
    e.binary(OpCode::IntAdd, addr, addr, b);
}
```

`segment_prefix()` возвращает `None` без явного байта префикса (подтверждено ревью A2 по iced) — неявный `ss` для `[rsp]` сюда не попадает.

RIP-относительный путь с сегментом: `gs:[rip+x]` — не встречается, но и не запрещён; ветка `RIP` делает `return` раньше сложения. Переместите проверку сегмента так, чтобы база складывалась и там (уберите ранний `return`, пусть `addr` заполняется и падает в общий хвост).

- [ ] **Step 3: Тест на отказ для неизвестных сегментов — обновить**

`a_segment_override_is_refused_not_read_as_a_linear_address` в `coverage.rs` проверял `gs:` — теперь он должен проверять, что `gs:` **поднимается** и что операций с `GS_BASE` в выводе есть ровно одна (`IntAdd` с входом `GS_BASE`). Переименовать: `a_gs_override_adds_the_segment_base_instead_of_being_dropped`.

- [ ] **Step 4: Прогнать, перепись, коммит**

```bash
git commit -m "fs and gs are bases, not prefixes to drop: the TEB becomes reachable"
```

---

## Task 11: `bt`-семейство, `lock`, одиночные строковые, `DF`

**Files:**
- Create: `crates/vect-lift/src/x86/bits.rs`, `crates/vect-lift/src/x86/string.rs`
- Modify: `regfile.rs` (`DF = reg(FLAGS_BASE + 6, 1)`), `mod.rs`, `tests/oracle/mod.rs` (DF в состоянии, `undefined_flags`)
- Test: `oracle_mode64.rs`, `oracle_mode32.rs`, `coverage.rs`

**Interfaces:**
- `undefined_flags`: `Bt | Bts | Btr | Btc` → `PF | AF | ZF | SF | OF` (SDM: «OF, SF, ZF, AF, PF undefined»).
- `lock` — `insn.has_lock_prefix()` игнорируется везде: ни одна ветка не смотрит на него. Тест: `lock xadd [rsp+8], rcx` и `lock cmpxchg`? — `cmpxchg` не в стадии; `lock xadd`, `lock or [m], r`, `lock inc [m]` — три теста.

- [ ] **Step 1: Тесты**

```rust
#[test]
fn bit_tests_agree_on_cf_and_the_modified_bit() {
    let mut o = Oracle::new(64);
    o.check(|a| a.bt(rax, rcx)).expect("bt r, r — бит по модулю 64");
    o.check(|a| a.bt(eax, 5u32)).expect("bt r32, imm");
    o.check(|a| a.bts(rax, rcx)).expect("bts");
    o.check(|a| a.btr(rax, 3u32)).expect("btr");
    o.check(|a| a.btc(ax, cx)).expect("btc r16");
    o.check(|a| a.bts(qword_ptr(rsp + 8), 9u32)).expect("bts m, imm — внутри операнда");
    o.check(|a| {
        // bt m, r адресует биты ЗА операндом: rcx = 100 → байт +12, бит 4.
        a.mov(rcx, 100i64)?;
        a.bt(qword_ptr(rsp + 8), rcx)
    })
    .expect("bt m, r — смещение за пределы операнда");
    o.check(|a| {
        a.mov(rcx, -9i64)?;
        a.bts(qword_ptr(rsp + 0x20), rcx)
    })
    .expect("bts m, r — отрицательное смещение");
}

#[test]
fn a_lock_prefix_changes_nothing_for_one_thread() {
    let mut o = Oracle::new(64);
    o.check(|a| a.lock().xadd(qword_ptr(rsp + 8), rcx)).expect("lock xadd");
    o.check(|a| a.lock().or(qword_ptr(rsp + 8), rcx)).expect("lock or");
    o.check(|a| a.lock().inc(qword_ptr(rsp + 8))).expect("lock inc");
}

#[test]
fn single_string_ops_step_by_df() {
    // Состояние #7 поднимает DF; остальные — вразнобой из генератора.
    let mut o = Oracle::new(64);
    o.check(|a| { a.lea(rdi, qword_ptr(rsp + 0x100))?; a.stosd() }).expect("stosd");
    o.check(|a| { a.lea(rdi, qword_ptr(rsp + 0x100))?; a.stosq() }).expect("stosq");
    o.check(|a| { a.lea(rdi, qword_ptr(rsp + 0x100))?; a.stosb() }).expect("stosb");
    o.check(|a| { a.lea(rsi, qword_ptr(rsp + 0x100))?; a.lea(rdi, qword_ptr(rsp + 0x200))?; a.movsd() }).expect("movsd (string)");
    o.check(|a| { a.lea(rsi, qword_ptr(rsp + 0x100))?; a.lea(rdi, qword_ptr(rsp + 0x200))?; a.movsb() }).expect("movsb");
    o.check(|a| { a.lea(rsi, qword_ptr(rsp + 0x100))?; a.lodsd() }).expect("lodsd");
    o.check(|a| { a.lea(rdi, qword_ptr(rsp + 0x100))?; a.scasb() }).expect("scasb — флаги как cmp al, [rdi]");
    o.check(|a| { a.lea(rsi, qword_ptr(rsp + 0x100))?; a.lea(rdi, qword_ptr(rsp + 0x200))?; a.cmpsd() }).expect("cmpsd");
}

#[test]
fn rep_string_ops_are_refused_because_a_loop_is_not_one_instruction() {
    let mut o = Oracle::new(64);
    let err = o.check(|a| { a.mov(rcx, 4i64)?; a.rep().stosd() });
    assert!(matches!(err, Err(OracleError::Lift(LiftError::Unsupported(_)))), "{err:?}");
}
```

`lea` перед строковыми — потому что `rdi/rsi` из состояния случайны, а страница одна. Оракул на `DF = 1` шагает назад — `rsp + 0x100 − w` тоже внутри страницы.

В `CodeAssembler` строковые формы: `a.stosd()` собирает `stosd` без операндов; `a.movsd()` — **SSE `movsd` требует операндов**, без них это строковая `movsd`: имена в iced `code_asm` — `movsd(xmm, xmm)` для SSE и `movsd()` для строковой; проверить компиляцией.

- [ ] **Step 2: `bits.rs`**

```rust
//! `bt`, `bts`, `btr`, `btc`.
//!
//! Регистровая форма берёт бит по модулю ширины. Форма с памятью и
//! регистровым смещением — нет: смещение знаковое и адресует байты ЗА
//! операндом. Это не редкость, это `_bittest` в любом Windows-заголовке.

use iced_x86::{Instruction, Mnemonic, OpKind};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::{Emitter, effective_address, read_operand, write_operand};
use super::regfile::CF;
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_bit_test(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();

        let memory_with_register = insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register;
        let w: u16 = if memory_with_register {
            u16::try_from(insn.memory_size().size()).unwrap_or(ptr)
        } else {
            read_operand(&mut e, insn, 0, ptr)?.size // только ширина; повторное чтение ниже
        };

        // Где лежит слово, содержащее бит, и номер бита в нём.
        let (word, addr, bit_index) = if memory_with_register {
            let ea = effective_address(&mut e, insn, ptr)?;
            let n = read_operand(&mut e, insn, 1, ptr)?; // ширина w
            // Знаковое смещение в словах: n >> log2(w·8), арифметически.
            let sn = e.temp(ptr);
            if n.size == ptr { e.unary(OpCode::Copy, sn, n); } else { e.unary(OpCode::IntSExt, sn, n); }
            let shift = Varnode::constant(u64::from((w * 8).trailing_zeros()), ptr);
            let word_off = e.temp(ptr);
            e.binary(OpCode::IntSRight, word_off, sn, shift);
            let byte_off = e.temp(ptr);
            e.binary(OpCode::IntMult, byte_off, word_off, Varnode::constant(u64::from(w), ptr));
            let addr = e.temp(ptr);
            e.binary(OpCode::IntAdd, addr, ea, byte_off);
            let word = e.temp(w);
            e.unary(OpCode::Load, word, addr);
            let idx = e.temp(w);
            let narrowed = e.temp(w);
            e.binary(OpCode::SubPiece, narrowed, sn, Varnode::constant(0, 1));
            e.binary(OpCode::IntAnd, idx, narrowed, Varnode::constant(u64::from(w * 8 - 1), w));
            (word, Some(addr), idx)
        } else {
            let word = read_operand(&mut e, insn, 0, ptr)?;
            let n_raw = read_operand(&mut e, insn, 1, ptr)?;
            let n = e.temp(w);
            if n_raw.size == w { e.unary(OpCode::Copy, n, n_raw); } else { e.unary(OpCode::IntZExt, n, n_raw); }
            let idx = e.temp(w);
            e.binary(OpCode::IntAnd, idx, n, Varnode::constant(u64::from(w * 8 - 1), w));
            (word, None, idx)
        };

        let shifted = e.temp(w);
        e.binary(OpCode::IntRight, shifted, word, bit_index);
        let low = e.temp(1);
        e.binary(OpCode::SubPiece, low, shifted, Varnode::constant(0, 1));
        e.binary(OpCode::IntAnd, CF, low, Varnode::constant(1, 1));

        if m == Mnemonic::Bt {
            return Ok(());
        }
        let mask = e.temp(w);
        e.binary(OpCode::IntLeft, mask, Varnode::constant(1, w), bit_index);
        let result = e.temp(w);
        match m {
            Mnemonic::Bts => e.binary(OpCode::IntOr, result, word, mask),
            Mnemonic::Btc => e.binary(OpCode::IntXor, result, word, mask),
            _ => {
                let inv = e.temp(w);
                e.unary(OpCode::IntNot, inv, mask);
                e.binary(OpCode::IntAnd, result, word, inv);
            }
        }
        match addr {
            Some(addr) => { e.push(Op::new(OpCode::Store, &[addr, result])); Ok(()) }
            None => write_operand(&mut e, insn, 0, result, ptr, bits),
        }
    }
}
```

**Регистровый `bt r, imm` при `w = 2` и `imm = 20`:** маска `w·8 − 1 = 15` — по манулу. `bt m, imm` — бит по модулю (imm маскируется `w·8−1`), смещения за операнд нет — ветка `else` это и делает, потому что `op1_kind` там `Immediate8`.

`read_operand(…, 0)` в первой строке для ширины выдаёт `Load` — для памяти это лишний `Load`, который ниже повторяется. Уберите: ширину берите как `op_size`-эквивалент: сделать `operand::op_size` `pub(super)`.

- [ ] **Step 3: `string.rs`**

```rust
//! Одиночные строковые: `stos`, `movs`, `lods`, `scas`, `cmps` без `rep`.
//!
//! Шаг — `±w` по DF, выбранный маской, а не ветвлением. `rep`-формы
//! отказывают: цикл в одной инструкции VIR-Low не выражается, а интринсик с
//! невыраженным побочным эффектом в память — ложь, которая выглядит правдой.

use iced_x86::{Instruction, Mnemonic};
use vect_ir::{Op, OpCode, Varnode};

use super::operand::Emitter;
use super::regfile::{AF, CF, DF, OF};
use crate::LiftError;

impl super::X86Lifter {
    pub(super) fn lift_string(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        if insn.has_rep_prefix() || insn.has_repe_prefix() || insn.has_repne_prefix() {
            return Err(LiftError::Unsupported(format!("{:?} с rep: цикл", insn.mnemonic())));
        }
        let ptr = self.pointer_size_inner();
        let mut e = Emitter::new(out, insn.ip());
        let m = insn.mnemonic();
        let w: u16 = match m {
            Mnemonic::Stosb | Mnemonic::Movsb | Mnemonic::Lodsb | Mnemonic::Scasb | Mnemonic::Cmpsb => 1,
            Mnemonic::Stosw | Mnemonic::Movsw | Mnemonic::Lodsw | Mnemonic::Scasw | Mnemonic::Cmpsw => 2,
            Mnemonic::Stosd | Mnemonic::Movsd | Mnemonic::Lodsd | Mnemonic::Scasd | Mnemonic::Cmpsd => 4,
            Mnemonic::Stosq | Mnemonic::Movsq | Mnemonic::Lodsq | Mnemonic::Scasq | Mnemonic::Cmpsq => 8,
            other => return Err(LiftError::Unsupported(format!("{other:?}"))),
        };
        // Префикс размера адреса (esi/edi в 64-бит) — отказ, как в effective_address.
        if insn.memory_base() != iced_x86::Register::None
            && super::regfile::varnode_of(insn.memory_base()).map_or(0, |v| v.size) != ptr
        {
            return Err(LiftError::Unsupported(format!("{m:?} with an address-size override")));
        }
        let si = Varnode::reg(48, ptr);
        let di = Varnode::reg(56, ptr);
        let acc = Varnode::reg(0, w);

        // step = w − 2·w·DF  (DF = 0 → +w, DF = 1 → −w)
        let dfz = e.temp(ptr);
        e.unary(OpCode::IntZExt, dfz, DF);
        let twice = e.temp(ptr);
        e.binary(OpCode::IntMult, twice, dfz, Varnode::constant(u64::from(w) * 2, ptr));
        let step = e.temp(ptr);
        e.binary(OpCode::IntSub, step, Varnode::constant(u64::from(w), ptr), twice);

        let uses_si = matches!(m, Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq
            | Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq
            | Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq);
        let uses_di = !matches!(m, Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq);

        let src = if uses_si { let t = e.temp(w); e.unary(OpCode::Load, t, si); Some(t) } else { None };
        match m {
            Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq => {
                e.push(Op::new(OpCode::Store, &[di, acc]));
            }
            Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq => {
                e.push(Op::new(OpCode::Store, &[di, src.expect("movs читает si")]));
            }
            Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => {
                let v = src.expect("lods читает si");
                if self.bits_inner() == 64 && w == 4 { e.unary(OpCode::IntZExt, Varnode::reg(0, 8), v); }
                else { e.unary(OpCode::Copy, acc, v); }
            }
            Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq => {
                // cmp acc, [di]
                let mem = e.temp(w);
                e.unary(OpCode::Load, mem, di);
                compare_flags(&mut e, acc, mem);
            }
            _ => {
                // cmps: cmp [si], [di]
                let mem = e.temp(w);
                e.unary(OpCode::Load, mem, di);
                compare_flags(&mut e, src.expect("cmps читает si"), mem);
            }
        }
        if uses_si { e.binary(OpCode::IntAdd, si, si, step); }
        if uses_di { e.binary(OpCode::IntAdd, di, di, step); }
        Ok(())
    }
}

/// Флаги `cmp a, b` — та же формула, что в `alu.rs`.
fn compare_flags(e: &mut Emitter<'_>, a: Varnode, b: Varnode) {
    let result = e.temp(a.size);
    e.binary(OpCode::IntSub, result, a, b);
    e.binary(OpCode::IntLess, CF, a, b);
    e.binary(OpCode::IntSBorrow, OF, a, b);
    super::alu::aux_flag(e, a, b, true);
    super::alu_result_flags(e, result);
}
```

`DF` в `regfile.rs`: `pub const DF: Varnode = reg(FLAGS_BASE + 6, 1)`. Оракул пишет `DF` из `st.flags & state::DF` и **сравнивает** его (никто из стадии его не меняет; `cld/std` — добавить сюда же как `Copy DF, 0/1`, две строки, в `data.rs`).

Диспетчер: `Bt | Bts | Btr | Btc => lift_bit_test`; двадцать строковых мнемоник → `lift_string`; `Cld | Std → lift_data`.

**Внимание, `Movsd` и `Cmpsd`:** мнемоника одна на SSE и строковую форму. Диспетчер в `mod.rs` начинает `match` **с проверки по `Code`**, до всех мнемоник:

```rust
// Строковые movsd/cmpsd делят мнемонику с SSE; различает их только кодировка.
match insn.code() {
    iced_x86::Code::Movsd_m32_m32 | iced_x86::Code::Cmpsd_m32_m32 => return self.lift_string(insn, out),
    _ => {}
}
```

После этого `Mnemonic::Movsd` уходит в `lift_sse`, а `Mnemonic::Cmpsd` — в интринсики (задача 12) без дополнительных проверок.

- [ ] **Step 4: Прогнать, перепись, коммит**

```bash
git commit -m "bt family with offsets past the operand, lock as nothing, and string ops one step at a time"
```

---

## Task 12: `INTRINSIC` — идентичность по `Code`

**Files:**
- Modify: `crates/vect-ir/src/op.rs` (`Intrinsic(IntrinsicId)`, `IntrinsicId`), `crates/vect-ir/tests/funcir_test.rs`
- Create: `crates/vect-lift/src/x86/intrinsic.rs`
- Modify: `mod.rs`, `crates/vect-vir-interp/src/{lib,eval}.rs` (сопоставления), `crates/vect-cli/src/main.rs` (`vir` печатает имя), `crates/vect-cli/src/census.rs` (`Intrinsic(_)`)
- Test: `crates/vect-lift/tests/intrinsic_test.rs` (создать), `coverage.rs`

**Interfaces:**
- `vect_ir::IntrinsicId(pub u32)`; `OpCode::Intrinsic(IntrinsicId)`; `Display` для `Op` печатает `INTRINSIC#<id>`.
- `X86Lifter::intrinsic_name(id: IntrinsicId) -> Option<String>` — `iced_x86::Code::try_from(id.0 as usize).ok().map(|c| format!("{c:?}"))`.
- `OpCode::has_output` для `Intrinsic(_)` — `true` («может»); `Op.output` у него `Option`, и `int3` строит `Op::new` без выхода.
- Оракул интринсики не гоняет; `coverage.rs` считает их отдельной таблицей.

- [ ] **Step 1: `vect-ir`**

```rust
/// Непрозрачный идентификатор интринсика. Что за ним стоит — знает лифтер;
/// здесь это число, по которому два интринсика можно отличить друг от друга.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IntrinsicId(pub u32);
```

`OpCode` перестаёт быть `Copy`? — нет: `IntrinsicId` — `Copy`, `OpCode` остаётся `Copy`. `Display` `Op`: для `Intrinsic(id)` — `INTRINSIC#{id.0}`. `ALL`/`OPCODE_COUNT`/`index_in_all` в `funcir_test.rs`: `Intrinsic(IntrinsicId(0))` как представитель; `index_in_all` — `OpCode::Intrinsic(_) => …`.

Тест в `funcir_test.rs`:

```rust
#[test]
fn an_intrinsic_without_an_output_is_legal_and_prints_its_id() {
    let op = Op::new(OpCode::Intrinsic(IntrinsicId(7)), &[]);
    assert_eq!(op.to_string(), "INTRINSIC#7");
    let with = Op::with_output(OpCode::Intrinsic(IntrinsicId(7)), Varnode::temp(0, 8), &[Varnode::reg(0, 8)]);
    assert_eq!(with.to_string(), "t0:8 = INTRINSIC#7 reg[0]:8"); // подстроить под фактический формат Display
}
```

- [ ] **Step 2: `intrinsic.rs`**

```rust
//! Инструкции, чью семантику стадия намеренно не описывает.
//!
//! Идентичность — `iced::Code`, точная форма кодирования. Не мнемоника:
//! `cvtsi2sd xmm, r32` и `cvtsi2sd xmm, r64` — разные операции. И не строка:
//! после слияния remu64 интерпретатор передаст ту же инструкцию движку по
//! этому же номеру.
//!
//! Входы — все операнды-источники как варноды (память — через `Load`),
//! выход — приёмник. Несколько приёмников (`cpuid`, `rdtsc`) — один узел
//! с temp-выходом суммарной ширины и `SubPiece` в каждый.

use iced_x86::{Code, Instruction, Mnemonic, OpKind};
use vect_ir::{IntrinsicId, Op, OpCode, Varnode};

use super::operand::{Emitter, read_operand, write_operand};
use super::regfile;
use crate::LiftError;

/// Мнемоники, которые эта стадия отдаёт в `INTRINSIC`.
pub(super) fn is_intrinsic(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        m,
        M::Cpuid | M::Rdtsc | M::Rdtscp | M::Xgetbv | M::Int3 | M::Int
            // скалярный FP
            | M::Addsd | M::Subsd | M::Mulsd | M::Divsd | M::Sqrtsd | M::Minsd | M::Maxsd
            | M::Addss | M::Subss | M::Mulss | M::Divss | M::Sqrtss
            | M::Comisd | M::Ucomisd | M::Comiss | M::Ucomiss
            | M::Cvtsi2sd | M::Cvtsi2ss | M::Cvttsd2si | M::Cvtsd2si | M::Cvtss2sd | M::Cvtsd2ss
            | M::Cvttss2si | M::Cvtss2si
            // упакованное
            | M::Addpd | M::Mulpd | M::Subpd | M::Addps | M::Mulps | M::Subps
            | M::Psrldq | M::Pslldq | M::Psrlq | M::Psllq | M::Psrld | M::Pslld | M::Psrlw | M::Psllw
            | M::Pshufd | M::Pshufb | M::Shufps | M::Shufpd
            | M::Punpcklbw | M::Punpcklwd | M::Punpckldq | M::Punpcklqdq
            | M::Punpckhbw | M::Punpckhwd | M::Punpckhdq | M::Punpckhqdq
            | M::Pcmpeqb | M::Pcmpeqw | M::Pcmpeqd | M::Pcmpgtb | M::Pcmpgtw | M::Pcmpgtd
            | M::Pmovmskb | M::Movmskps | M::Movmskpd
            | M::Paddb | M::Paddw | M::Paddd | M::Paddq | M::Psubb | M::Psubw | M::Psubd | M::Psubq
            | M::Cvtdq2pd | M::Cvtdq2ps | M::Cvtps2pd | M::Cvtpd2ps
            | M::Cmpsd | M::Cmpss  // SSE-формы; строковая cmpsd ушла раньше по Code
    )
}

/// Ноль операций: подсказки и барьеры без архитектурного эффекта в
/// однопоточной семантике. Тот же исход, что у `nop`.
pub(super) fn is_hint(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(m, M::Prefetchw | M::Prefetcht0 | M::Prefetcht1 | M::Prefetcht2 | M::Prefetchnta
        | M::Pause | M::Lfence | M::Mfence | M::Sfence | M::Endbr64 | M::Endbr32)
}

/// Что инструкция пишет сверх явных операндов, и что читает неявно.
fn implicit(insn: &Instruction) -> (Vec<Varnode>, Vec<Varnode>) {
    // (входы, выходы) в порядке регистрового файла.
    let eax = Varnode::reg(0, 4);
    let ecx = Varnode::reg(8, 4);
    let edx = Varnode::reg(16, 4);
    let ebx = Varnode::reg(24, 4);
    match insn.mnemonic() {
        Mnemonic::Cpuid => (vec![eax, ecx], vec![eax, ebx, ecx, edx]),
        Mnemonic::Rdtsc => (vec![], vec![edx, eax]),
        Mnemonic::Rdtscp => (vec![], vec![edx, eax, ecx]),
        Mnemonic::Xgetbv => (vec![ecx], vec![edx, eax]),
        _ => (vec![], vec![]),
    }
}

impl super::X86Lifter {
    pub fn intrinsic_name(id: IntrinsicId) -> Option<String> {
        Code::try_from(id.0 as usize).ok().map(|c| format!("{c:?}"))
    }

    pub(super) fn lift_intrinsic(&self, insn: &Instruction, out: &mut vect_ir::FuncIr) -> Result<(), LiftError> {
        let ptr = self.pointer_size_inner();
        let bits = self.bits_inner();
        let mut e = Emitter::new(out, insn.ip());
        let id = IntrinsicId(insn.code() as u32);
        let (mut inputs, implicit_outs) = implicit(insn);

        // Явные операнды: первый — приёмник (и обычно источник), остальные — источники.
        let explicit_count = insn.op_count();
        for i in 0..explicit_count {
            match insn.op_kind(i) {
                OpKind::Register | OpKind::Memory => {
                    let v = read_operand(&mut e, insn, i, ptr)?;
                    // Скалярный FP читает и пишет только младшую дорожку: 8 для *sd, 4 для *ss.
                    inputs.push(scalar_lane(insn, i, v));
                }
                k if is_imm(k) => inputs.push(read_operand(&mut e, insn, i, ptr)?),
                _ => return Err(LiftError::UnsupportedOperand { mnemonic: format!("{:?}", insn.mnemonic()), index: i }),
            }
        }

        // Выходы.
        let explicit_out = (explicit_count > 0 && matches!(insn.op0_kind(), OpKind::Register | OpKind::Memory)
            && !matches!(insn.mnemonic(), Mnemonic::Comisd | Mnemonic::Ucomisd | Mnemonic::Comiss | Mnemonic::Ucomiss))
            .then_some(0u32);
        // comis* пишут флаги: выходы — ZF, PF, CF (и обнуляют OF, SF, AF).
        let flag_outs: Vec<Varnode> = if matches!(insn.mnemonic(), Mnemonic::Comisd | Mnemonic::Ucomisd | Mnemonic::Comiss | Mnemonic::Ucomiss) {
            vec![regfile::ZF, regfile::PF, regfile::CF]
        } else { vec![] };

        let mut outs: Vec<Varnode> = implicit_outs;
        outs.extend(flag_outs.iter().copied());
        let total: u16 = outs.iter().map(|v| v.size).sum::<u16>()
            + explicit_out.map_or(0, |i| operand_lane_size(insn, i));

        if total == 0 {
            e.push(Op::new(OpCode::Intrinsic(id), &inputs));
            return Ok(());
        }
        let result = e.temp(total);
        e.push(Op::with_output(OpCode::Intrinsic(id), result, &inputs));

        // Раздать куски: явный приёмник — первый (младший), затем неявные.
        let mut off: u64 = 0;
        if let Some(i) = explicit_out {
            let lane = operand_lane_size(insn, i);
            let piece = e.temp(lane);
            e.binary(OpCode::SubPiece, piece, result, Varnode::constant(off, 1));
            off += u64::from(lane);
            write_lane(&mut e, insn, i, piece, ptr, bits)?;
        }
        for dst in outs {
            let piece = e.temp(dst.size);
            e.binary(OpCode::SubPiece, piece, result, Varnode::constant(off, 1));
            off += u64::from(dst.size);
            if bits == 64 && dst.size == 4 && dst.offset < regfile::XMM_BASE && dst.offset < 128 {
                e.unary(OpCode::IntZExt, Varnode::reg(dst.offset, 8), piece);
            } else {
                e.unary(OpCode::Copy, dst, piece);
            }
        }
        if !flag_outs.is_empty() {
            for f in [regfile::OF, regfile::SF, regfile::AF] {
                e.unary(OpCode::Copy, f, Varnode::constant(0, 1));
            }
        }
        Ok(())
    }
}
```

`scalar_lane`, `operand_lane_size`, `write_lane`, `is_imm` — вспомогательные: для мнемоник с суффиксом `sd`/`ss` и xmm-операндом — `reg(off, 8)`/`reg(off, 4)`; иначе полный операнд. `write_lane` — как `write_operand`, но для xmm-дорожки пишет `Varnode::reg(off, lane)` напрямую. `cvttsd2si r64, xmm` — приёмник GP (полная ширина, `write_operand`).

`int3`/`int n`: `op_count` 0/1 (imm), выходов нет → узел без выхода. Поток управления для CFG уже решён в `vect-disasm` (`Flow::Interrupt` или аналог) — лифтер это не меняет.

Диспетчер (в конце `match`, **до** `Nop`): `m if intrinsic::is_hint(m) => Ok(())`, `m if intrinsic::is_intrinsic(m) => self.lift_intrinsic(insn, out)`.

- [ ] **Step 3: Тесты `intrinsic_test.rs`**

```rust
use iced_x86::code_asm::*;
use vect_ir::{FuncIr, OpCode, Varnode};
use vect_lift::Lifter;
use vect_lift::x86::{X86Lifter, regfile};

fn lift(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> FuncIr {
    let mut a = CodeAssembler::new(bits).unwrap();
    f(&mut a).unwrap();
    let bytes = a.assemble(0x1000).unwrap();
    let mut ir = FuncIr::new();
    X86Lifter::new(bits).lift_bytes(&bytes, 0x1000, &mut ir).expect("lifts");
    ir
}

fn the_intrinsic(ir: &FuncIr) -> &vect_ir::Op {
    ir.ops().map(|(_, op)| op).find(|op| matches!(op.code, OpCode::Intrinsic(_))).expect("есть интринсик")
}

#[test]
fn cpuid_names_its_inputs_and_writes_all_four_outputs() {
    let ir = lift(64, |a| a.cpuid());
    let op = the_intrinsic(&ir);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(0, 4), Varnode::reg(8, 4)]);
    assert_eq!(op.output.unwrap().size, 16);
    // Каждый из eax/ebx/ecx/edx получает запись (в 64-бит — IntZExt в 8).
    for off in [0u64, 24, 8, 16] {
        assert!(ir.ops().any(|(_, o)| o.output == Some(Varnode::reg(off, 8)) && o.code == OpCode::IntZExt), "{off}");
    }
}

#[test]
fn a_scalar_double_add_touches_only_the_low_lane() {
    let ir = lift(64, |a| a.addsd(xmm0, xmm1));
    let op = the_intrinsic(&ir);
    let x0 = regfile::xmm(0);
    assert_eq!(op.inputs.as_slice(), &[Varnode::reg(x0.offset, 8), Varnode::reg(regfile::xmm(1).offset, 8)]);
    assert!(ir.ops().any(|(_, o)| o.output == Some(Varnode::reg(x0.offset, 8)) && o.code == OpCode::Copy));
    assert!(!ir.ops().any(|(_, o)| o.output == Some(x0)), "весь xmm0 не переписывается");
}

#[test]
fn int3_is_an_intrinsic_without_an_output() {
    let ir = lift(64, |a| a.int3());
    let op = the_intrinsic(&ir);
    assert!(op.output.is_none());
    assert!(op.inputs.is_empty());
}

#[test]
fn the_id_is_the_encoding_and_names_back_to_it() {
    let ir = lift(64, |a| a.cvtsi2sd(xmm0, rax));
    let OpCode::Intrinsic(id) = the_intrinsic(&ir).code else { unreachable!() };
    assert_eq!(X86Lifter::intrinsic_name(id).as_deref(), Some("Cvtsi2sd_xmm_rm64"));
}

#[test]
fn hints_produce_nothing_and_are_not_refused() {
    for f in [
        (|a: &mut CodeAssembler| a.pause()) as fn(&mut CodeAssembler) -> Result<(), IcedError>,
        |a| a.lfence(),
        |a| a.prefetchw(byte_ptr(rax)),
    ] {
        let ir = lift(64, f);
        assert!(ir.is_empty());
    }
}

#[test]
fn ucomisd_writes_the_three_flags_it_defines_and_clears_the_rest() {
    let ir = lift(64, |a| a.ucomisd(xmm0, xmm1));
    for f in [regfile::ZF, regfile::PF, regfile::CF] {
        assert!(ir.ops().any(|(_, o)| o.output == Some(f) && o.code == OpCode::Copy), "{f}");
    }
    for f in [regfile::OF, regfile::SF, regfile::AF] {
        assert!(ir.ops().any(|(_, o)| o.output == Some(f) && o.inputs[0] == Varnode::constant(0, 1)), "{f}");
    }
}
```

- [ ] **Step 4: CLI `vir` и `census`**

В `main.rs::vir`, печать операции: если `op.code` — `Intrinsic(id)`, печатать `{op}  ; {name}` с `X86Lifter::intrinsic_name(id)`. В `census.rs` — `Intrinsic(_)`.

- [ ] **Step 5: Прогнать, перепись, коммит**

`cargo test --workspace`; `census --intrinsics` по kernel32 — доля INTRINSIC в сообщение коммита.

```bash
git commit -m "INTRINSIC named by encoding, so the emulator can take it back later"
```

---

## Task 13: Закрытие стадии — ворота 99%, перепись, журнал

**Files:**
- Modify: `crates/vect-cli/tests/census_test.rs` (снять `#[ignore]`), `crates/vect-lift/tests/coverage.rs`, `crates/vect-lift/src/x86/mod.rs` (док-список), `docs/superpowers/journals/2026-09-11-stage-a2b-journal.md`, `docs/superpowers/plans/2026-09-11-stage-a2b-coverage.md` (раздел «Что дальше»)

- [ ] **Step 1: Снять `#[ignore]` и прогнать**

Run: `cargo test -p vect-cli --test census_test -- --nocapture`
Expected: PASS на всех пяти образах. Если нет — таблица отказов в сообщении говорит, что осталось; решение по каждому — честно, интринсик или отказ с обоснованием в журнале. **Порог не двигать.**

- [ ] **Step 2: Перепись `coverage.rs`**

`every_mnemonic_this_stage_claims_is_actually_lifted` расширяется на все мнемоники задач 4–11 в обоих режимах; интринсики — отдельный тест `every_intrinsic_this_stage_claims_produces_exactly_one_intrinsic_node`. Док-комментарий `X86Lifter` — обновлённый список (таблица по семействам).

- [ ] **Step 3: Журнал и «что дальше»**

В журнал — итоговые числа `census` по пяти образам, что осталось в отказах (топ-10 по `Code` каждого образа) и почему. В план — раздел:

```markdown
## Что даёт A2b и чего в нём нет

**Есть:** ≥ 99% на пяти образах; оракул на 32 состояниях; xmm; сегментные базы;
INTRINSIC по Code.
**Нет (следующие стадии):** rep-строковые, x87, AVX/ymm, таблицы переходов,
семантика FP (интринсики), cmpxchg, попадание INTRINSIC в интерпретатор через remu64 (H).
```

- [ ] **Step 4: Финальные ворота и коммит**

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
git commit -m "A2b closes on a number: ninety-nine percent on five images, printed by the command that measures it"
```

---

## Самопроверка плана по спеку

| Спек | Задача |
|---|---|
| §4 мульти-состояние, флаги и память в состоянии, печать номера | 1 |
| §6 `vectre census`, таблица по `Code`, `--intrinsics`, ворота-тест | 2, 13 |
| §5.1 `u128`, `Piece`, деление, `DivideByZero` | 3 |
| §5.2 `leave`, `cdq`-семейство, `xchg/xadd/bswap` | 4 |
| §5.2 `imul/mul/div/idiv`, неопределённые флаги | 5 |
| §5.2 `adc/sbb` | 6 |
| §5.2 `rol/ror/rcl/rcr` | 7 |
| §5.2 `cmovcc/setcc` (спек относит к §3 п.6) | 8 |
| §5.3 xmm, пересылки, побитовые, сравнение xmm в оракуле | 9 |
| §5.4 сегментные базы | 10 |
| §5.5 `bt`-семейство, `lock`; §5.6 одиночные строковые, `DF`, отказ `rep` | 11 |
| §5.7 `INTRINSIC` по `Code`, несколько выходов, подсказки как `nop` | 12 |
| §7 тесты: оракул, перепись, интерпретатор, ворота | 1–13 |
| §2 критерий ≥ 99% + доля INTRINSIC | 2, 13 |

Не покрыто планом намеренно: `cld/std` упомянуты в задаче 11 (две строки); `cmpxchg` — не в спеке и не в плане (в переписи не показался).

---

## Что даёт A2b и чего в нём нет

Записано по закрытию стадии (задача 13); числа — с прогона `vectre census`
в журнале, ворота `the_stage_gate_is_99_percent_on_every_sample` сняты с
`#[ignore]` и зелёные.

**Есть:** ≥ 99% на пяти образах — `System32\notepad.exe` 99.94%,
`System32\kernel32.dll` 99.97%, `System32\wintrust.dll` 99.96%,
`SysWOW64\wintrust.dll` 99.87%, `SysWOW64\notepad.exe` 99.78% (доля
`INTRINSIC` от 0.04% до 0.36%; всего 233 отказа на 345391 инструкцию);
оракул на 32 состояниях с флагами, `DF`, памятью и сегментными базами в
состоянии, 75 + 33 теста в двух режимах; xmm в регистровом файле,
SSE-пересылки и побитовые честно; сегментные базы `fs`/`gs`; `INTRINSIC`
по `Code`, один узел на инструкцию, 79 мнемоник, интерпретатор отвечает на
него `Unsupported`; перепись честных мнемоник (126, все ветки диспетчера в
обоих режимах), интринсиков (98/90 кодировок) и подсказок (11) — тестами;
246 тестов в рабочем пространстве, ни одного под `#[ignore]`.

**Нет (следующие стадии):** `rep`-строковые (96 отказов из 233 — цикл в
одной инструкции VIR-Low не выражается), x87, AVX/ymm, таблицы переходов
(косвенная цель остаётся вычисляемой, а не разрешённой), семантика FP
(интринсики: `mulsd`/`addsd`/`divsd` — 367 узлов в одном kernel32),
`cmpxchg`/`cmpxchg8b` (98 отказов из 233 — главный оставшийся класс),
`mov r/m16, sreg` (30 — селектор без варнода), попадание `INTRINSIC` в
интерпретатор через remu64 (H). Отдельно, вне VectRE: `execute_xadd` в
remu64 (`misc.rs:545`) на `xadd r, r` с одним регистром расходится с
процессором — к исправлению там.

Ещё одно «нет», записанное финальным ревью ветки: правило «флаг, которому SDM
не обещает значения, не пишется вовсе» выполняют все семейства A2b, но не два
семейства A2 — сдвиги (`shift.rs`) обнуляют `OF` при счётчике больше единицы
и `AF` после любого сдвига, логические `and`/`or`/`xor`/`test` (`alu.rs`)
обнуляют `AF`. Оракул сравнивает эти флаги с remu64 как есть, и обе стороны
согласны; в A2b они не тронуты — долг следующей стадии, не этой.
